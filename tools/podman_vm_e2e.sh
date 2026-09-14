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

readonly password_base64=$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "HOMEKHELPER_E2E_PASSWORD_BASE64='$password_base64' bash -s" <<'REMOTE'
set -euo pipefail

readonly override_directory='/etc/systemd/system/homekhelperd.service.d'
readonly override_file="$override_directory/podman-e2e.conf"
readonly container_name='homekhelper-podman-e2e'
readonly image='docker.io/library/busybox:1.36.1'
readonly cookie_jar=$(mktemp)
readonly password_base64="${HOMEKHELPER_E2E_PASSWORD_BASE64:?missing test password}"

cleanup() {
  podman rm --force "$container_name" >/dev/null 2>&1 || true
  rm -f -- "$override_file" "$cookie_jar"
  rmdir "$override_directory" 2>/dev/null || true
  systemctl daemon-reload
  systemctl restart homekhelperd.service || true
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet podman
podman info >/dev/null
podman image inspect "$image" >/dev/null 2>&1 || podman pull --quiet "$image"
podman rm --force "$container_name" >/dev/null 2>&1 || true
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
printf '[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\n' > "$override_file"
systemctl daemon-reload
systemctl restart homekhelperd.service
systemctl is-active --quiet homekhelperd.service

rm -f -- "$cookie_jar"
touch "$cookie_jar"
csrf=$(login | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
test -n "$csrf"
invoke() {
  curl --fail --silent --show-error --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "$2" \
    "http://127.0.0.1:9080/api/v1/plugins/containers.podman/operations/$1"
}

plugins=$(curl --fail --silent --cookie "$cookie_jar" http://127.0.0.1:9080/api/v1/plugins)
printf '%s' "$plugins" | grep --fixed-strings --quiet 'containers.podman'
printf '%s' "$(invoke list '{}')" | grep --fixed-strings --quiet "$container_name"
invoke start "{\"id\":\"$container_name\"}" >/dev/null
test "$(podman inspect --format '{{.State.Running}}' "$container_name")" = true
invoke restart "{\"id\":\"$container_name\"}" >/dev/null
invoke stop "{\"id\":\"$container_name\"}" >/dev/null
test "$(podman inspect --format '{{.State.Running}}' "$container_name")" = false

unsafe_status=$(curl --silent --output /dev/null --write-out '%{http_code}' --cookie "$cookie_jar" \
  --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
  --data '{"id":"podman;shutdown"}' \
  http://127.0.0.1:9080/api/v1/plugins/containers.podman/operations/start)
test "$unsafe_status" = 400
REMOTE

printf '%s\n' 'Podman plugin VM integration test passed.'
