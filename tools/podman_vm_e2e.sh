#!/usr/bin/env bash
# Exercise the optional Podman plugin through the real restricted helper in the disposable VM.
# It never formats or mounts a filesystem and the test workload has no network attachment.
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
readonly pull_test_image="${HOMEKHELPER_PODMAN_PULL_TEST_IMAGE:-}"
readonly pull_test_image_base64=$(printf '%s' "$pull_test_image" | base64 | tr -d '\n')
readonly btrfs_vm_device="${HOMEKHELPER_BTRFS_VM_DEVICE:-}"
readonly btrfs_vm_device_base64=$(printf '%s' "$btrfs_vm_device" | base64 | tr -d '\n')
readonly skip_apt_update="${HOMEKHELPER_VM_SKIP_APT_UPDATE:-0}"
readonly skip_btrfs_phase="${HOMEKHELPER_PODMAN_SKIP_BTRFS:-0}"
readonly skip_image_pull="${HOMEKHELPER_PODMAN_SKIP_PULL:-0}"
[[ $skip_apt_update == 0 || $skip_apt_update == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_SKIP_APT_UPDATE must be 0 or 1' >&2
    exit 2
}
[[ $skip_btrfs_phase == 0 || $skip_btrfs_phase == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_PODMAN_SKIP_BTRFS must be 0 or 1' >&2
    exit 2
}
[[ $skip_image_pull == 0 || $skip_image_pull == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_PODMAN_SKIP_PULL must be 0 or 1' >&2
    exit 2
}
if [[ -n $pull_test_image ]]; then
    pull_test_repository=${pull_test_image%@sha256:*}
    pull_test_digest=${pull_test_image##*@sha256:}
    if [[ $pull_test_image != *@sha256:* || ${#pull_test_repository} -gt 512 \
        || -z $pull_test_repository || $pull_test_repository == /* || $pull_test_repository == */ \
        || $pull_test_repository == *..* || ! $pull_test_repository =~ ^[-A-Za-z0-9._/:]+$ \
        || ! $pull_test_digest =~ ^[A-Fa-f0-9]{64}$ ]]; then
        printf '%s\n' 'HOMEKHELPER_PODMAN_PULL_TEST_IMAGE must be a valid immutable repository@sha256 digest' >&2
        exit 2
    fi
fi
if [[ -n $pull_test_image && $skip_image_pull == 1 ]]; then
    printf '%s\n' 'HOMEKHELPER_PODMAN_PULL_TEST_IMAGE requires HOMEKHELPER_PODMAN_SKIP_PULL=0' >&2
    exit 2
fi

readonly password_base64=$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "HOMEKHELPER_E2E_PASSWORD_BASE64='$password_base64' HOMEKHELPER_E2E_TEST_IMAGE_BASE64='$test_image_base64' HOMEKHELPER_E2E_PULL_TEST_IMAGE_BASE64='$pull_test_image_base64' HOMEKHELPER_E2E_BTRFS_DEVICE_BASE64='$btrfs_vm_device_base64' HOMEKHELPER_VM_SKIP_APT_UPDATE='$skip_apt_update' HOMEKHELPER_PODMAN_SKIP_BTRFS='$skip_btrfs_phase' HOMEKHELPER_PODMAN_SKIP_PULL='$skip_image_pull' bash -s" <<'REMOTE'
set -Eeuo pipefail
e2e_stage='guest setup'
step() {
  e2e_stage=$1
  printf 'Podman VM E2E stage: %s\n' "$e2e_stage"
}
trap 'status=$?; printf "Podman VM E2E failed during %s at line %s (status %s)\\n" "$e2e_stage" "$LINENO" "$status" >&2; exit "$status"' ERR

readonly override_directory='/etc/systemd/system/homekhelperd.service.d'
readonly override_file="$override_directory/podman-e2e.conf"
readonly container_name='homekhelper-podman-e2e'
readonly port_container_name='homekhelper-podman-port-e2e'
readonly volume_container_name='homekhelper-podman-volume-e2e'
readonly rollback_volume_container_name='homekhelper-podman-volume-rollback-e2e'
readonly shared_volume_scope="homekhelper-podman-shared-e2e-$$"
readonly shared_volume_name='shared-data'
readonly shared_volume_consumer_one="homekhelper-podman-shared-consumer-one-e2e-$$"
readonly shared_volume_consumer_two="homekhelper-podman-shared-consumer-two-e2e-$$"
readonly network_name='homekhelper-podman-network-e2e'
readonly secondary_network_name='homekhelper-podman-network-e2e-secondary'
readonly removable_network_name='homekhelper-podman-network-e2e-removable'
readonly stack_network_name='homekhelper-podman-stack-network-e2e'
readonly backup_job_id="podman-volume-backup-e2e-$$"
readonly backup_destination="$backup_job_id"
readonly backup_restore_directory="$backup_job_id-restored"
readonly shared_backup_job_id="podman-shared-volume-backup-e2e-$$"
readonly shared_backup_destination="$shared_backup_job_id"
readonly backup_data_root='/var/lib/homekhelper/data'
readonly image=$(printf '%s' "${HOMEKHELPER_E2E_TEST_IMAGE_BASE64:?missing test image}" | base64 --decode)
readonly pull_test_image=$(printf '%s' "${HOMEKHELPER_E2E_PULL_TEST_IMAGE_BASE64:-}" | base64 --decode)
readonly btrfs_vm_device=$(printf '%s' "${HOMEKHELPER_E2E_BTRFS_DEVICE_BASE64:-}" | base64 --decode)
if [[ "$image" == docker.io/library/nginx:* ]]; then
  # Nginx's image entrypoint expects nginx argv; BusyBox has no custom entrypoint and uses a
  # signal-aware shell loop. Keeping this fixture portable lets offline VMs reuse a cached image.
  readonly container_command_json='["nginx","-g","daemon off;"]'
else
  readonly container_command_json='["sh","-c","exec sleep 600"]'
fi
readonly skip_apt_update="${HOMEKHELPER_VM_SKIP_APT_UPDATE:-0}"
readonly skip_btrfs_phase="${HOMEKHELPER_PODMAN_SKIP_BTRFS:-0}"
readonly skip_image_pull="${HOMEKHELPER_PODMAN_SKIP_PULL:-0}"
readonly managed_volume_root='/var/lib/homekhelper-privileged/containers'
readonly managed_volume_subvolume_name=".homekhelper-podman-e2e-root-$$"
readonly managed_volume_subvolume_path="/var/lib/$managed_volume_subvolume_name"
readonly var_lib_mode_before=$(stat -c '%a' /var/lib)
readonly btrfs_image='/var/lib/homekhelper/podman-e2e-btrfs.img'
managed_volume_mount_owned=false
managed_volume_subvolume_owned=false
managed_volume_mount_temporarily_removed=false
btrfs_image_owned=false
backup_job_created=false
shared_backup_job_created=false
readonly cookie_jar=$(mktemp)
readonly password_base64="${HOMEKHELPER_E2E_PASSWORD_BASE64:?missing test password}"

cleanup() {
  if [ "$managed_volume_mount_temporarily_removed" = true ]; then
    mount -t btrfs -o "subvol=$managed_volume_subvolume_name,nosuid,nodev" \
      "$btrfs_vm_device" "$managed_volume_root" || true
    if findmnt --mountpoint "$managed_volume_root" >/dev/null 2>&1; then
      managed_volume_mount_temporarily_removed=false
    fi
  fi
  if [ -n "${csrf:-}" ]; then
    for id in "$container_name" "$port_container_name" "$volume_container_name" \
      "$rollback_volume_container_name" "$shared_volume_consumer_one" \
      "$shared_volume_consumer_two"; do
      curl --silent --show-error --output /dev/null --cookie "$cookie_jar" \
        --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
        --data "{\"id\":\"$id\"}" \
        http://127.0.0.1:9080/api/v1/plugins/containers.podman/operations/remove || true
      systemctl stop "homekhelper-container-$id.service" >/dev/null 2>&1 || true
      systemctl reset-failed "homekhelper-container-$id.service" >/dev/null 2>&1 || true
    done
  fi
  podman rm --force "$container_name" >/dev/null 2>&1 || true
  podman rm --force "$port_container_name" >/dev/null 2>&1 || true
  podman rm --force "$volume_container_name" >/dev/null 2>&1 || true
  podman rm --force "$rollback_volume_container_name" >/dev/null 2>&1 || true
  podman rm --force "$shared_volume_consumer_one" >/dev/null 2>&1 || true
  podman rm --force "$shared_volume_consumer_two" >/dev/null 2>&1 || true
  podman network rm "$network_name" >/dev/null 2>&1 || true
  podman network rm "$secondary_network_name" >/dev/null 2>&1 || true
  podman network rm "$removable_network_name" >/dev/null 2>&1 || true
  podman network rm "$stack_network_name" >/dev/null 2>&1 || true
  if [ "$backup_job_created" = true ] && [ -n "${csrf:-}" ]; then
    curl --silent --show-error --output /dev/null --cookie "$cookie_jar" \
      --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
      --data "{\"id\":\"$backup_job_id\"}" \
      http://127.0.0.1:9080/api/v1/plugins/backup.core/operations/remove || true
    rm -rf -- "$backup_data_root/$backup_restore_directory" \
      "$backup_data_root/backups/$backup_destination"
  fi
  if [ "$shared_backup_job_created" = true ] && [ -n "${csrf:-}" ]; then
    curl --silent --show-error --output /dev/null --cookie "$cookie_jar" \
      --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
      --data "{\"id\":\"$shared_backup_job_id\"}" \
      http://127.0.0.1:9080/api/v1/plugins/backup.core/operations/remove || true
    rm -rf -- "$backup_data_root/backups/$shared_backup_destination"
  fi
  if [ "$skip_btrfs_phase" != 1 ]; then
    btrfs subvolume delete "$managed_volume_root/$volume_container_name/app-data" >/dev/null 2>&1 || true
    btrfs subvolume delete "$managed_volume_root/$volume_container_name/retained-data" >/dev/null 2>&1 || true
    btrfs subvolume delete "$managed_volume_root/$volume_container_name" >/dev/null 2>&1 || rmdir "$managed_volume_root/$volume_container_name" >/dev/null 2>&1 || true
    btrfs subvolume delete "$managed_volume_root/$rollback_volume_container_name/app-data" >/dev/null 2>&1 || true
    btrfs subvolume delete "$managed_volume_root/$rollback_volume_container_name" >/dev/null 2>&1 || rmdir "$managed_volume_root/$rollback_volume_container_name" >/dev/null 2>&1 || true
    btrfs subvolume delete "$managed_volume_root/.homekhelper-shared/$shared_volume_scope/$shared_volume_name" >/dev/null 2>&1 || true
    rmdir "$managed_volume_root/.homekhelper-shared/$shared_volume_scope" >/dev/null 2>&1 || true
    rmdir "$managed_volume_root/.homekhelper-backup-snapshots" >/dev/null 2>&1 || true
  fi
  rm -f -- "$override_file" "$cookie_jar"
  if [ "$managed_volume_mount_owned" = true ] \
      && findmnt --mountpoint "$managed_volume_root" >/dev/null 2>&1; then
    umount "$managed_volume_root" || true
  fi
  if [ "$managed_volume_subvolume_owned" = true ] \
      && ! findmnt --mountpoint "$managed_volume_root" >/dev/null 2>&1; then
    btrfs subvolume delete "$managed_volume_subvolume_path" >/dev/null 2>&1 || true
  fi
  if [ "$(stat -c '%a' /var/lib)" != "$var_lib_mode_before" ]; then
    printf 'Podman VM E2E changed /var/lib mode from %s; restoring it.\n' \
      "$var_lib_mode_before" >&2
    chmod "$var_lib_mode_before" /var/lib || true
  fi
  test "$(stat -c '%a' /var/lib)" = "$var_lib_mode_before"
  if [ "$btrfs_image_owned" = true ]; then
    rm -f -- "$btrfs_image"
  fi
  rmdir "$override_directory" 2>/dev/null || true
  systemctl daemon-reload
  systemctl restart homekhelperd.service || true
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive
missing_packages=()
command -v podman >/dev/null 2>&1 || missing_packages+=(podman)
# Netavark invokes nft for the default rootful bridge. Minimal Debian installs using
# --no-install-recommends may have Podman without this runtime dependency, so provision it before
# treating the runtime as ready.
command -v nft >/dev/null 2>&1 || missing_packages+=(nftables)
# Netavark also requires Aardvark DNS to maintain names as containers join and leave networks.
test -x /usr/lib/podman/aardvark-dns || missing_packages+=(aardvark-dns)
if [ "$skip_btrfs_phase" != 1 ]; then
  command -v btrfs >/dev/null 2>&1 || missing_packages+=(btrfs-progs)
fi
if ((${#missing_packages[@]} > 0)); then
  if [ "$skip_apt_update" != 1 ]; then
    apt-get update --quiet
  fi
  apt-get install --yes --quiet "${missing_packages[@]}"
fi
podman info >/dev/null
if [ "$skip_btrfs_phase" != 1 ]; then
  install --directory --mode 0700 "$managed_volume_root"
  if [ -n "$btrfs_vm_device" ]; then
    # Explicit-device mode is reserved for a disposable guest-only Btrfs device. Never format
    # this device or remove an image path while this mode is active.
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
  else
    if findmnt --mountpoint "$managed_volume_root" --noheadings >/dev/null 2>&1; then
      test "$(findmnt --mountpoint "$managed_volume_root" --noheadings --output FSTYPE)" = btrfs
    else
      test ! -e "$btrfs_image" && test ! -L "$btrfs_image"
      btrfs_image_owned=true
      managed_volume_mount_owned=true
      truncate --size=768M "$btrfs_image"
      mkfs.btrfs --force "$btrfs_image" >/dev/null
      mount -o loop "$btrfs_image" "$managed_volume_root"
    fi
  fi
  chown root:root "$managed_volume_root"
  chmod 0700 "$managed_volume_root"
  test "$(stat -c '%a' /var/lib)" = "$var_lib_mode_before"
fi
podman image inspect "$image" >/dev/null 2>&1 || podman pull --quiet "$image"

image_digest=$(podman image inspect --format '{{index .RepoDigests 0}}' "$image")
test -n "$image_digest"
podman rm --force "$container_name" >/dev/null 2>&1 || true
podman rm --force "$port_container_name" >/dev/null 2>&1 || true
podman rm --force "$volume_container_name" >/dev/null 2>&1 || true
podman rm --force "$rollback_volume_container_name" >/dev/null 2>&1 || true
podman create --name "$container_name" --network none --restart=no "$image" sleep 600 >/dev/null

password=$(printf '%s' "$password_base64" | base64 --decode)
login_payload=$(printf '%s' "$password" | python3 -c \
  'import json,sys; print(json.dumps({"username":"integration-admin","password":sys.stdin.read()}))')
login() {
  curl --fail --silent --show-error --cookie-jar "$cookie_jar" \
    --header 'content-type: application/json' --data "$login_payload" \
    http://127.0.0.1:9080/api/v1/auth/login
}
csrf=$(login | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
test -n "$csrf"

plugins=$(curl --fail --silent --cookie "$cookie_jar" http://127.0.0.1:9080/api/v1/plugins)
! printf '%s' "$plugins" | grep --fixed-strings --quiet 'containers.podman'

install --directory --mode 0755 "$override_directory"
printf '[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\nEnvironment=HOMEKHELPER_BACKUP_APP_VOLUME_SNAPSHOTS=true\n' > "$override_file"
systemctl daemon-reload
systemctl restart homekhelperd.service
systemctl is-active --quiet homekhelperd.service
for attempt in 1 2 3 4 5; do
  curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null && break
  sleep 1
done
curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null

rm -f -- "$cookie_jar"
touch "$cookie_jar"
csrf=$(login | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
test -n "$csrf"
invoke() {
  local response status body
  response=$(curl --silent --show-error --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "$2" \
    --write-out $'\n%{http_code}' \
    "http://127.0.0.1:9080/api/v1/plugins/containers.podman/operations/$1")
  status=${response##*$'\n'}
  body=${response%$'\n'*}
  if [[ $status != 2* ]]; then
    printf 'Podman operation %s failed with HTTP %s: %s\n' "$1" "$status" "$body" >&2
    return 1
  fi
  printf '%s' "$body"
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
    printf 'Podman backup operation %s failed with HTTP %s: %s\n' \
      "$1" "$status" "$body" >&2
    return 1
  fi
  printf '%s' "$body"
}
# A crafted volume name must be rejected before it can escape the managed Btrfs root.
if invoke create "{\"id\":\"$rollback_volume_container_name\",\"image\":\"$image_digest\",\"volumes\":[{\"name\":\"../../homekhelper-confinement-escape\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"zstd\"}]}" >/dev/null 2>&1; then
  printf '%s\n' 'Podman accepted a managed volume path traversal' >&2
  exit 1
fi
test ! -e /var/lib/homekhelper-privileged/homekhelper-confinement-escape

plugins=$(curl --fail --silent --cookie "$cookie_jar" http://127.0.0.1:9080/api/v1/plugins)
printf '%s' "$plugins" | grep --fixed-strings --quiet 'containers.podman'
printf '%s' "$(invoke list '{}')" | grep --fixed-strings --quiet "$container_name"
# Image acquisition is a dedicated typed operation; `create` itself never pulls implicitly.
# The normal smoke path tests the endpoint with a cached digest. Set
# HOMEKHELPER_PODMAN_PULL_TEST_IMAGE to an uncached immutable digest to exercise actual registry
# transfer through the daemon/helper IPC path; the guest must be able to reach that registry.
e2e_stage='image pull through API and helper'
if [ "$skip_image_pull" = 1 ]; then
  podman image inspect "$image_digest" >/dev/null
elif [ -n "$pull_test_image" ]; then
  if podman image inspect "$pull_test_image" >/dev/null 2>&1; then
    printf '%s\n' 'Podman pull test image must not already be cached in the guest' >&2
    exit 1
  fi
  printf '%s\n' 'Running actual uncached Podman image pull through HomeKhelper API/helper.'
  invoke pull_image "{\"image\":\"$pull_test_image\"}" >/dev/null
  podman image inspect "$pull_test_image" >/dev/null
else
  invoke pull_image "{\"image\":\"$image_digest\"}" >/dev/null
fi
e2e_stage='container runtime and network lifecycle'
invoke start "{\"id\":\"$container_name\"}" >/dev/null
test "$(podman inspect --format '{{.State.Running}}' "$container_name")" = true
invoke restart "{\"id\":\"$container_name\"}" >/dev/null
invoke stop "{\"id\":\"$container_name\"}" >/dev/null
test "$(podman inspect --format '{{.State.Running}}' "$container_name")" = false

# Network creation is an idempotent ensure operation. Typed port and volume fields must reach
# Podman without the browser or daemon selecting a host source directory.
invoke ensure_network "{\"id\":\"$network_name\"}" >/dev/null
invoke ensure_network "{\"id\":\"$network_name\"}" >/dev/null
invoke ensure_network "{\"id\":\"$secondary_network_name\"}" >/dev/null
podman network inspect "$network_name" >/dev/null
invoke list_networks '{}' | grep --fixed-strings --quiet "$network_name"
invoke ensure_network "{\"id\":\"$removable_network_name\"}" >/dev/null
invoke remove_network "{\"id\":\"$removable_network_name\"}" >/dev/null
! podman network inspect "$removable_network_name" >/dev/null 2>&1
invoke create "{\"id\":\"$port_container_name\",\"image\":\"$image_digest\",\"network\":\"$network_name\",\"ports\":[{\"host_port\":18081,\"container_port\":8080,\"protocol\":\"tcp\"}]}" >/dev/null
invoke connect_network "{\"id\":\"$port_container_name\",\"network\":\"$secondary_network_name\"}" >/dev/null
invoke connect_network "{\"id\":\"$port_container_name\",\"network\":\"$secondary_network_name\"}" >/dev/null
podman inspect "$port_container_name" | grep --fixed-strings --quiet '18081'
podman inspect "$port_container_name" | grep --fixed-strings --quiet "$secondary_network_name"
invoke disconnect_network "{\"id\":\"$port_container_name\",\"network\":\"$secondary_network_name\"}" >/dev/null
invoke disconnect_network "{\"id\":\"$port_container_name\",\"network\":\"$secondary_network_name\"}" >/dev/null
! podman inspect "$port_container_name" | grep --fixed-strings --quiet "$secondary_network_name"

# A persisted Podman stack owns declarative metadata while retaining its running workload and
# runtime network when only that metadata is removed.
stack_catalog_payload=$(HOMEKHELPER_E2E_IMAGE="$image_digest" python3 - <<'PY'
import json
import os

print(json.dumps({
    'manifest_version': 1,
    'id': 'homekhelper-podman-port-e2e',
    'name': 'Podman stack member',
    'runtime': 'podman',
    'description': 'Disposable stack member',
    'package': {'format_version': 1, 'image': os.environ['HOMEKHELPER_E2E_IMAGE']},
}))
PY
)
invoke_apps() {
  local response status body
  response=$(curl --silent --show-error --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "$2" \
    --write-out $'\n%{http_code}' \
    "http://127.0.0.1:9080/api/v1/plugins/apps.core/operations/$1")
  status=${response##*$'\n'}
  body=${response%$'\n'*}
  if [[ $status != 2* ]]; then
    printf 'Apps operation %s failed with HTTP %s: %s\n' "$1" "$status" "$body" >&2
    return 1
  fi
  printf '%s' "$body"
}
invoke_apps_expect_managed_volume_removal_blocked() {
  local response status body
  response=$(curl --silent --show-error --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "{\"id\":\"$1\"}" \
    --write-out $'\n%{http_code}' \
    http://127.0.0.1:9080/api/v1/plugins/apps.core/operations/remove_catalog)
  status=${response##*$'\n'}
  body=${response%$'\n'*}
  if [[ $status != 400 ]] || [[ $body != *'still declares managed volumes'* ]]; then
    printf 'Removing catalog entry %s with declared volumes should be rejected (HTTP 400); got HTTP %s: %s\n' \
      "$1" "$status" "$body" >&2
    return 1
  fi
}
ensure_host_access_token() {
  if [[ -z ${host_access_token:-} ]]; then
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
# Compose is interpreted only as bounded catalog metadata; it never executes a Compose CLI or
# forwards YAML fields as runtime arguments. Exercise the Podman flavor explicitly.
compose_payload=$(HOMEKHELPER_E2E_IMAGE="$image_digest" python3 - <<'PY'
import json
import os

document = "services:\n  web:\n    image: " + os.environ['HOMEKHELPER_E2E_IMAGE'] + "\n    ports:\n      - '18082:8080'\n    volumes:\n      - app-data:/var/lib/web:ro\nvolumes:\n  app-data: {}\n"
print(json.dumps({'runtime': 'podman', 'prefix': 'podman-e2e', 'document': document}))
PY
)
compose_import=$(invoke_apps import_compose "$compose_payload")
printf '%s' "$compose_import" | grep --fixed-strings --quiet 'podman-e2e-web'
podman_catalog=$(invoke_apps list_catalog '{}')
printf '%s' "$podman_catalog" | grep --fixed-strings --quiet 'podman-e2e-web'
printf '%s' "$podman_catalog" | grep --fixed-strings --quiet 'podman-e2e-default'
invoke_apps_expect_managed_volume_removal_blocked 'podman-e2e-web'
retire_catalog_volume 'podman-e2e-web' 'app-data'
invoke_apps remove_catalog '{"id":"podman-e2e-web"}' >/dev/null
invoke_apps upsert_catalog "$stack_catalog_payload" >/dev/null
invoke_apps upsert '{"id":"homekhelper-podman-port-e2e","name":"Podman stack member","url":"https://stack.example","embed_url":null,"icon":null,"enabled":true}' >/dev/null
invoke ensure_network "{\"id\":\"$stack_network_name\"}" >/dev/null
invoke connect_network "{\"id\":\"$port_container_name\",\"network\":\"$stack_network_name\"}" >/dev/null
invoke_apps upsert_stack '{"manifest_version":1,"id":"homekhelper-podman-stack-e2e","name":"Podman E2E stack","runtime":"podman","app_ids":["homekhelper-podman-port-e2e"],"network":"homekhelper-podman-stack-network-e2e","enabled":true}' >/dev/null
podman inspect "$port_container_name" | grep --fixed-strings --quiet "$stack_network_name"
invoke_apps remove_stack '{"id":"homekhelper-podman-stack-e2e"}' >/dev/null
podman inspect "$port_container_name" | grep --fixed-strings --quiet "$stack_network_name"
invoke_apps remove '{"id":"homekhelper-podman-port-e2e"}' >/dev/null
invoke_apps remove_catalog '{"id":"homekhelper-podman-port-e2e"}' >/dev/null

unsafe_status=$(curl --silent --output /dev/null --write-out '%{http_code}' --cookie "$cookie_jar" \
  --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
  --data '{"id":"podman;shutdown"}' \
  http://127.0.0.1:9080/api/v1/plugins/containers.podman/operations/start)
test "$unsafe_status" = 400

if [ "$skip_btrfs_phase" != 1 ]; then
  step 'managed Btrfs volume creation and compression'
# API-side purge requires an exact app-catalog volume declaration. Register the typed plan for
# this disposable workload so the test reaches the Podman helper's confirmed purge path.
volume_catalog_payload=$(HOMEKHELPER_E2E_IMAGE="$image_digest" python3 - <<'PY'
import json
import os

print(json.dumps({
    'manifest_version': 1,
    'id': 'homekhelper-podman-volume-e2e',
    'name': 'Podman managed volume E2E',
    'runtime': 'podman',
    'description': 'Disposable managed-volume integration workload',
    'package': {
        'format_version': 1,
        'image': os.environ['HOMEKHELPER_E2E_IMAGE'],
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
step 'create container with managed Btrfs subvolumes'
invoke create "{\"id\":\"$volume_container_name\",\"image\":\"$image_digest\",\"command\":$container_command_json,\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"zstd\"},{\"name\":\"retained-data\",\"mount_path\":\"/var/lib/retained\"}]}" >/dev/null
volume_path="/var/lib/homekhelper-privileged/containers/$volume_container_name/app-data"
retained_volume_path="/var/lib/homekhelper-privileged/containers/$volume_container_name/retained-data"
step 'verify managed subvolumes and requested compression'
btrfs subvolume show "$volume_path" >/dev/null
btrfs subvolume show "$retained_volume_path" >/dev/null
printf '%s' 'preserve-this-sibling-volume' > "$retained_volume_path/purge-sibling-marker"
retained_volume_sha256=$(sha256sum "$retained_volume_path/purge-sibling-marker" | awk '{print $1}')
btrfs property get "$volume_path" compression | grep --fixed-strings --quiet 'compression=zstd'
podman inspect "$volume_container_name" | grep --fixed-strings --quiet "$volume_path"
if [ -n "$btrfs_vm_device" ]; then
  step 'Btrfs mount-loss refusal and recovery'
  invoke start "{\"id\":\"$volume_container_name\"}" >/dev/null
  test "$(podman inspect --format '{{.State.Running}}' "$volume_container_name")" = true
  podman exec "$volume_container_name" sh -c 'printf %s btrfs-live-mount > /var/lib/app/live-mount-marker'
  live_marker_sha256=$(sha256sum "$volume_path/live-mount-marker" | awk '{print $1}')
  invoke restart "{\"id\":\"$volume_container_name\"}" >/dev/null
  test "$(podman inspect --format '{{.State.Running}}' "$volume_container_name")" = true
  test "$(sha256sum "$volume_path/live-mount-marker" | awk '{print $1}')" = "$live_marker_sha256"

  step 'back up and restore a live Podman managed volume'
  podman exec "$volume_container_name" sh -c \
    'printf %s podman-volume-backup-fixture > /var/lib/app/backup-marker'
  ! test -e "$backup_data_root/$backup_restore_directory"
  ! test -L "$backup_data_root/$backup_restore_directory"
  ! test -e "$backup_data_root/backups/$backup_destination"
  ! test -L "$backup_data_root/backups/$backup_destination"
  backup_job_created=true
  backup_invoke upsert "{\"id\":\"$backup_job_id\",\"name\":\"Podman volume backup E2E\",\"source\":\"volumes-graceful-podman/default/$volume_container_name/app-data\",\"destination\":\"$backup_destination\",\"enabled\":true,\"keep_versions\":2}" >/dev/null
  backup_result=$(backup_invoke run "{\"id\":\"$backup_job_id\"}")
  backup_version=$(printf '%s' "$backup_result" | python3 -c \
    'import json,sys; print(json.load(sys.stdin)["version"])')
  [[ $backup_version =~ ^[0-9]{20}$ ]]
  test "$(cat "$backup_data_root/backups/$backup_destination/$backup_version/backup-marker")" = \
    podman-volume-backup-fixture
  test "$(podman inspect --format '{{.State.Running}}' "$volume_container_name")" = true
  restore_result=$(backup_invoke restore \
    "{\"id\":\"$backup_job_id\",\"version\":\"$backup_version\",\"destination\":\"$backup_restore_directory\"}" \
  )
  printf '%s' "$restore_result" | python3 -c \
    'import json,sys; result=json.load(sys.stdin); assert isinstance(result.get("files"), int) and result["files"] >= 1'
  test "$(cat "$backup_data_root/$backup_restore_directory/backup-marker")" = \
    podman-volume-backup-fixture

  step 'reject an unconfirmed direct restore without changing the managed volume'
  podman exec "$volume_container_name" sh -c \
    'printf %s modified-after-backup > /var/lib/app/backup-marker'
  modified_marker_sha256=$(sha256sum "$volume_path/backup-marker" | awk '{print $1}')
  restore_ledger='/var/lib/homekhelper-privileged/managed-backup-volume-restores.json'
  if [ -f "$restore_ledger" ]; then
    restore_ledger_before=$(sha256sum "$restore_ledger" | awk '{print $1}')
  else
    restore_ledger_before=missing
  fi
  restore_snapshot_root="$managed_volume_root/.homekhelper-backup-snapshots"
  bad_restore_payload=$(HOMEKHELPER_E2E_JOB="$backup_job_id" \
    HOMEKHELPER_E2E_VERSION="$backup_version" \
    HOMEKHELPER_E2E_CONTAINER="$volume_container_name" python3 - <<'PY'
import json
import os

print(json.dumps({
    'id': os.environ['HOMEKHELPER_E2E_JOB'],
    'version': os.environ['HOMEKHELPER_E2E_VERSION'],
    'destination': 'volume:default/' + os.environ['HOMEKHELPER_E2E_CONTAINER'] + '/app-data',
    'runtime': 'podman',
    'confirmation': 'wrong confirmation phrase',
}))
PY
  )
  bad_restore_response=$(curl --silent --show-error --cookie "$cookie_jar" \
    --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
    --data "$bad_restore_payload" --write-out $'\n%{http_code}' \
    http://127.0.0.1:9080/api/v1/plugins/backup.core/operations/restore)
  bad_restore_status=${bad_restore_response##*$'\n'}
  if [[ $bad_restore_status == 2* ]]; then
    printf '%s\n' 'Podman direct volume restore accepted an incorrect confirmation phrase' >&2
    exit 1
  fi
  test "$(sha256sum "$volume_path/backup-marker" | awk '{print $1}')" = \
    "$modified_marker_sha256"
  if [ -f "$restore_ledger" ]; then
    test "$restore_ledger_before" != missing
    test "$(sha256sum "$restore_ledger" | awk '{print $1}')" = "$restore_ledger_before"
  else
    test "$restore_ledger_before" = missing
  fi
  if [ -d "$restore_snapshot_root" ]; then
    test -z "$(find "$restore_snapshot_root" -mindepth 1 -maxdepth 1 \
      \( -name 'restore-*' -o -name 'restore-*.previous' \) -print -quit)"
  fi
  test "$(podman inspect --format '{{.State.Running}}' "$volume_container_name")" = true

  step 'restore the backup directly to the existing Podman Btrfs volume'
  direct_restore_confirmation="RESTORE BACKUP $backup_job_id VERSION $backup_version TO VOLUME:default/$volume_container_name/app-data"
  direct_restore_payload=$(HOMEKHELPER_E2E_JOB="$backup_job_id" \
    HOMEKHELPER_E2E_VERSION="$backup_version" \
    HOMEKHELPER_E2E_CONTAINER="$volume_container_name" \
    HOMEKHELPER_E2E_CONFIRMATION="$direct_restore_confirmation" python3 - <<'PY'
import json
import os

print(json.dumps({
    'id': os.environ['HOMEKHELPER_E2E_JOB'],
    'version': os.environ['HOMEKHELPER_E2E_VERSION'],
    'destination': 'volume:default/' + os.environ['HOMEKHELPER_E2E_CONTAINER'] + '/app-data',
    'runtime': 'podman',
    'confirmation': os.environ['HOMEKHELPER_E2E_CONFIRMATION'],
}))
PY
  )
  direct_restore_result=$(backup_invoke restore "$direct_restore_payload")
  direct_restore_id=$(printf '%s' "$direct_restore_result" | python3 -c \
    'import json,sys; result=json.load(sys.stdin); assert result["published"] is True; print(result["restore_id"])')
  test -n "$direct_restore_id"
  test "$(cat "$volume_path/backup-marker")" = podman-volume-backup-fixture
  test "$(podman inspect --format '{{.State.Running}}' "$volume_container_name")" = true
  if [ -d "$restore_snapshot_root" ]; then
    test ! -e "$restore_snapshot_root/restore-$direct_restore_id"
    test ! -e "$restore_snapshot_root/restore-$direct_restore_id.previous"
  fi
  python3 - "$restore_ledger" "$direct_restore_id" <<'PY'
import json
import pathlib
import sys

ledger_path = pathlib.Path(sys.argv[1])
restore_id = sys.argv[2]
ledger = json.loads(ledger_path.read_text())
record = ledger['restores'].get(restore_id)
assert record is not None, 'finalized restore journal entry is missing'
assert record['state'] == 'committed', 'restore journal was not finalized'
PY

  step 'create two Podman consumers of one stack-scoped Btrfs volume'
  shared_volume_path="$managed_volume_root/.homekhelper-shared/$shared_volume_scope/$shared_volume_name"
  test ! -e "$shared_volume_path" && test ! -L "$shared_volume_path"
  shared_volume_spec="[{\"name\":\"$shared_volume_name\",\"mount_path\":\"/var/lib/shared\",\"shared_scope\":\"$shared_volume_scope\"}]"
  for shared_consumer in "$shared_volume_consumer_one" "$shared_volume_consumer_two"; do
    invoke create "{\"id\":\"$shared_consumer\",\"image\":\"$image_digest\",\"command\":$container_command_json,\"volumes\":$shared_volume_spec}" >/dev/null
  done
  btrfs subvolume show "$shared_volume_path" >/dev/null
  invoke start "{\"id\":\"$shared_volume_consumer_one\"}" >/dev/null
  invoke start "{\"id\":\"$shared_volume_consumer_two\"}" >/dev/null
  test "$(podman inspect --format '{{.State.Running}}' "$shared_volume_consumer_one")" = true
  test "$(podman inspect --format '{{.State.Running}}' "$shared_volume_consumer_two")" = true
  for shared_consumer in "$shared_volume_consumer_one" "$shared_volume_consumer_two"; do
    podman inspect --format '{{range .Mounts}}{{.Source}} {{end}}' "$shared_consumer" \
      | grep --fixed-strings --quiet "$shared_volume_path"
  done
  podman exec "$shared_volume_consumer_one" sh -c \
    'printf %s shared-volume-original > /var/lib/shared/restore-marker'
  test "$(podman exec "$shared_volume_consumer_two" cat /var/lib/shared/restore-marker)" = \
    shared-volume-original

  step 'back up shared volume while both consumers are running'
  ! test -e "$backup_data_root/backups/$shared_backup_destination"
  ! test -L "$backup_data_root/backups/$shared_backup_destination"
  shared_backup_job_created=true
  backup_invoke upsert "{\"id\":\"$shared_backup_job_id\",\"name\":\"Podman shared volume restore E2E\",\"source\":\"shared-volumes/default/$shared_volume_scope/$shared_volume_name\",\"destination\":\"$shared_backup_destination\",\"enabled\":true,\"keep_versions\":2}" >/dev/null
  shared_backup_result=$(backup_invoke run "{\"id\":\"$shared_backup_job_id\"}")
  shared_backup_version=$(printf '%s' "$shared_backup_result" | python3 -c \
    'import json,sys; print(json.load(sys.stdin)["version"])')
  [[ $shared_backup_version =~ ^[0-9]{20}$ ]]
  test "$(cat "$backup_data_root/backups/$shared_backup_destination/$shared_backup_version/restore-marker")" = \
    shared-volume-original
  test "$(podman inspect --format '{{.State.Running}}' "$shared_volume_consumer_one")" = true
  test "$(podman inspect --format '{{.State.Running}}' "$shared_volume_consumer_two")" = true

  step 'restore shared volume and coordinate both original consumers'
  podman exec "$shared_volume_consumer_one" sh -c \
    'printf %s shared-volume-modified > /var/lib/shared/restore-marker'
  test "$(podman exec "$shared_volume_consumer_two" cat /var/lib/shared/restore-marker)" = \
    shared-volume-modified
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
    'runtime': 'podman',
    'confirmation': os.environ['HOMEKHELPER_E2E_CONFIRMATION'],
}))
PY
  )
  shared_restore_result=$(backup_invoke restore "$shared_restore_payload")
  shared_restore_id=$(printf '%s' "$shared_restore_result" | python3 -c \
    'import json,sys; result=json.load(sys.stdin); assert result["published"] is True; print(result["restore_id"])')
  test -n "$shared_restore_id"
  test "$(cat "$shared_volume_path/restore-marker")" = shared-volume-original
  test "$(podman exec "$shared_volume_consumer_one" cat /var/lib/shared/restore-marker)" = \
    shared-volume-original
  test "$(podman exec "$shared_volume_consumer_two" cat /var/lib/shared/restore-marker)" = \
    shared-volume-original
  test "$(podman inspect --format '{{.State.Running}}' "$shared_volume_consumer_one")" = true
  test "$(podman inspect --format '{{.State.Running}}' "$shared_volume_consumer_two")" = true
  if [ -d "$restore_snapshot_root" ]; then
    test ! -e "$restore_snapshot_root/restore-$shared_restore_id"
    test ! -e "$restore_snapshot_root/restore-$shared_restore_id.previous"
  fi
  backup_invoke finalize_volume_restore \
    "{\"id\":\"$shared_backup_job_id\",\"destination\":\"volume-shared:default/$shared_volume_scope/$shared_volume_name\",\"runtime\":\"podman\",\"restore_id\":\"$shared_restore_id\"}" >/dev/null
  backup_invoke resume_volume_restore \
    "{\"destination\":\"volume-shared:default/$shared_volume_scope/$shared_volume_name\",\"runtime\":\"podman\",\"restore_id\":\"$shared_restore_id\"}" >/dev/null
  recoveries=$(backup_invoke list_volume_restore_recoveries '{}')
  ! printf '%s' "$recoveries" | grep --fixed-strings --quiet "$shared_restore_id"
  test "$(podman inspect --format '{{.State.Running}}' "$shared_volume_consumer_one")" = true
  test "$(podman inspect --format '{{.State.Running}}' "$shared_volume_consumer_two")" = true
  step 'shared-volume restore and consumer recovery checks complete'

  invoke stop "{\"id\":\"$volume_container_name\"}" >/dev/null
  test "$(findmnt --mountpoint "$managed_volume_root" --noheadings --output FSTYPE)" = btrfs
  mount_source=$(findmnt --mountpoint "$managed_volume_root" --noheadings --output SOURCE)
  test "${mount_source%%[*}" = "$btrfs_vm_device"
  umount "$managed_volume_root"
  managed_volume_mount_temporarily_removed=true
  test -z "$(find "$managed_volume_root" -mindepth 1 -maxdepth 1 -print -quit)"
  if invoke start "{\"id\":\"$volume_container_name\"}" >/dev/null 2>&1; then
    printf '%s\n' 'Podman start unexpectedly succeeded without its managed Btrfs mount' >&2
    exit 1
  fi
  test "$(podman inspect --format '{{.State.Running}}' "$volume_container_name")" = false
  test -z "$(find "$managed_volume_root" -mindepth 1 -maxdepth 1 -print -quit)"
  mount -t btrfs -o "subvol=$managed_volume_subvolume_name,nosuid,nodev" \
    "$btrfs_vm_device" "$managed_volume_root"
  managed_volume_mount_temporarily_removed=false
  test "$(findmnt --mountpoint "$managed_volume_root" --noheadings --output FSTYPE)" = btrfs
  btrfs subvolume show "$volume_path" >/dev/null
  test "$(sha256sum "$volume_path/live-mount-marker" | awk '{print $1}')" = "$live_marker_sha256"
fi
step 'managed volume compression update and recompression'
dd if=/dev/zero of="$volume_path/recompress-fixture" bs=1M count=2 status=none
fixture_sha256=$(sha256sum "$volume_path/recompress-fixture" | awk '{print $1}')
# Even a stopped-but-existing container must be removed before its volume can be recompressed.
step 'confirm recompression refuses an existing stopped container'
if invoke recompress_managed_volume "{\"id\":\"$volume_container_name\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"zstd\"}],\"confirmation\":\"RECOMPRESS MANAGED VOLUME $volume_container_name/app-data zstd\"}" >/dev/null 2>&1; then
  printf '%s\n' 'Podman managed-volume recompression unexpectedly succeeded while the container existed' >&2
  exit 1
fi

# Runtime removal deliberately keeps data. The distinct purge operation needs the repeated
# identifier-bound phrase and refuses to operate until the runtime no longer owns the workload.
step 'remove stopped container while retaining volume data'
invoke remove "{\"id\":\"$volume_container_name\"}" >/dev/null
test -d "$volume_path"
step 'update retained volume compression policy'
invoke set_managed_volume_compression "{\"id\":\"$volume_container_name\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"lzo\"}],\"confirmation\":\"SET MANAGED VOLUME COMPRESSION $volume_container_name/app-data lzo\"}" >/dev/null
btrfs property get "$volume_path" compression | grep --fixed-strings --quiet 'compression=lzo'
step 'recompress retained volume data'
if ! invoke recompress_managed_volume "{\"id\":\"$volume_container_name\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"lzo\"}],\"confirmation\":\"RECOMPRESS MANAGED VOLUME $volume_container_name/app-data lzo\"}" >/dev/null; then
  printf '%s\n' 'Podman failed to recompress the retained Btrfs volume.' >&2
  exit 1
fi
step 'verify recompressed volume policy and data'
compression_after_recompress=$(btrfs property get "$volume_path" compression)
printf 'Compression property after recompression: %s\n' "$compression_after_recompress"
printf '%s' "$compression_after_recompress" | grep --fixed-strings --quiet 'compression=lzo'
fixture_sha256_after_recompress=$(sha256sum "$volume_path/recompress-fixture" | awk '{print $1}')
printf 'Fixture SHA-256 before/after recompression: %s / %s\n' \
  "$fixture_sha256" "$fixture_sha256_after_recompress"
test "$fixture_sha256_after_recompress" = "$fixture_sha256"
step 'restore default compression policy'
invoke set_managed_volume_compression "{\"id\":\"$volume_container_name\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\"}],\"confirmation\":\"SET MANAGED VOLUME COMPRESSION $volume_container_name/app-data default\"}" >/dev/null
test -z "$(btrfs property get "$volume_path" compression)"
step 'purge selected managed volume and retain sibling'
invoke purge_managed_volumes "{\"id\":\"$volume_container_name\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"lzo\"}],\"confirmation\":\"PURGE MANAGED VOLUMES $volume_container_name\"}" >/dev/null
step 'verify selected volume purge and sibling preservation'
# A retry after a lost success response is safe, and an exact-volume purge must preserve every
# unselected sibling subvolume and its contents.
if test -e "$volume_path"; then
  printf 'Purged managed volume still exists: %s\n' "$volume_path" >&2
  exit 1
fi
if ! btrfs subvolume show "$retained_volume_path" >/dev/null; then
  printf 'Sibling managed volume was not preserved: %s\n' "$retained_volume_path" >&2
  exit 1
fi
retained_volume_sha256_after_purge=$(sha256sum "$retained_volume_path/purge-sibling-marker" | awk '{print $1}')
if [ "$retained_volume_sha256_after_purge" != "$retained_volume_sha256" ]; then
  printf 'Sibling volume marker changed after purge: %s / %s\n' \
    "$retained_volume_sha256" "$retained_volume_sha256_after_purge" >&2
  exit 1
fi
remaining_volume_names=$(find "/var/lib/homekhelper-privileged/containers/$volume_container_name" -mindepth 1 -maxdepth 1 -printf '%f\n')
if [ "$remaining_volume_names" != retained-data ]; then
  printf 'Unexpected managed volumes remain after exact purge: %s\n' "$remaining_volume_names" >&2
  exit 1
fi
step 'retry exact purge idempotently'
invoke purge_managed_volumes "{\"id\":\"$volume_container_name\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"lzo\"}],\"confirmation\":\"PURGE MANAGED VOLUMES $volume_container_name\"}" >/dev/null
if test -e "$volume_path"; then
  printf 'Repeated purge recreated or retained the target volume: %s\n' "$volume_path" >&2
  exit 1
fi
step 'remove managed catalog entry'
btrfs subvolume show "$retained_volume_path" >/dev/null
test "$(sha256sum "$retained_volume_path/purge-sibling-marker" | awk '{print $1}')" = "$retained_volume_sha256"
retire_catalog_volume "$volume_container_name" 'app-data'
retire_catalog_volume "$volume_container_name" 'retained-data'
invoke_apps remove_catalog "{\"id\":\"$volume_container_name\"}" >/dev/null

# A runtime-side name collision must be rejected before the helper provisions any bind source.
# Verify it leaves the unrelated container and the managed-volume tree untouched.
step 'verify failed Podman create compensates Btrfs volume allocation'
podman create --name "$rollback_volume_container_name" --network none --restart=no "$image" sleep 600 >/dev/null
if invoke create "{\"id\":\"$rollback_volume_container_name\",\"image\":\"$image_digest\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"zstd\"}]}" >/dev/null 2>&1; then
  printf '%s\n' 'duplicate Podman create unexpectedly succeeded' >&2
  exit 1
fi
if test -e "/var/lib/homekhelper-privileged/containers/$rollback_volume_container_name/app-data"; then
  printf '%s\n' 'Failed Podman create left its newly allocated Btrfs volume behind.' >&2
  exit 1
fi
step 'Podman and managed-volume checks complete'

fi
REMOTE

if [[ $skip_btrfs_phase == 1 ]]; then
    printf '%s\n' 'Podman runtime VM integration test passed; Btrfs managed-volume phase was skipped.'
else
    printf '%s\n' 'Podman plugin VM integration test passed.'
fi
