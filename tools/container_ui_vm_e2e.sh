#!/usr/bin/env bash
# Exercise the Docker deployment and stack controls through the real browser UI in the
# disposable, loopback-only Debian VM. It never reaches a host container runtime.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"

readonly password_base64=$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "HOMEKHELPER_E2E_PASSWORD_BASE64='$password_base64' bash -s" <<'REMOTE'
set -euo pipefail

readonly override_directory='/etc/systemd/system/homekhelperd.service.d'
readonly override_file="$override_directory/docker-ui-e2e.conf"
readonly image='docker.io/library/busybox:1.36.1'
readonly cookie_password=$(printf '%s' "$HOMEKHELPER_E2E_PASSWORD_BASE64" | base64 --decode)

export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet docker.io chromium
systemctl enable --now docker.service
docker image inspect "$image" >/dev/null 2>&1 || docker pull --quiet "$image"
image_digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$image")
test -n "$image_digest"

install --directory --mode 0755 "$override_directory"
printf '[Service]\nEnvironment=HOMEKHELPER_DOCKER_RUNTIME=true\n' > "$override_file"
systemctl daemon-reload
systemctl restart homekhelperd.service
systemctl is-active --quiet homekhelperd.service

for attempt in 1 2 3 4 5; do
  curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null && break
  sleep 1
done
curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null

install --mode 0600 /dev/null /tmp/homekhelper-ui-container-input
printf '%s\n%s\n' "$cookie_password" "$image_digest" > /tmp/homekhelper-ui-container-input
REMOTE

scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -P "$ssh_port" tools/ui_browser_vm_e2e.py \
    "$ssh_target:/tmp/homekhelper-ui-browser-e2e.py"

# Read the temporary test password and pinned image digest on the VM. Both values remain local to
# this disposable test transport and are not emitted in logs or passed as process arguments.
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    'bash -s' <<'REMOTE'
set -euo pipefail
IFS= read -r password < /tmp/homekhelper-ui-container-input
IFS= read -r image < <(sed -n '2p' /tmp/homekhelper-ui-container-input)
rm -f /tmp/homekhelper-ui-container-input
cleanup() {
  docker rm --force browser-ui-container-e2e >/dev/null 2>&1 || true
  docker network rm browser-ui-container-network-e2e >/dev/null 2>&1 || true
  rm -f -- /etc/systemd/system/homekhelperd.service.d/docker-ui-e2e.conf
  rmdir /etc/systemd/system/homekhelperd.service.d 2>/dev/null || true
  systemctl daemon-reload
  systemctl restart homekhelperd.service || true
}
trap cleanup EXIT
HOMEKHELPER_UI_PASSWORD="$password" HOMEKHELPER_UI_CONTAINER_IMAGE="$image" \
  python3 /tmp/homekhelper-ui-browser-e2e.py
REMOTE

printf '%s\n' 'Container browser UI VM integration test passed.'
