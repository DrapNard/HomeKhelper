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
readonly runtime="${HOMEKHELPER_UI_CONTAINER_RUNTIME:-docker}"
case "$runtime" in
docker|podman) ;;
*)
    printf '%s\n' 'HOMEKHELPER_UI_CONTAINER_RUNTIME must be docker or podman' >&2
    exit 2
    ;;
esac

readonly password_base64=$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "HOMEKHELPER_E2E_PASSWORD_BASE64='$password_base64' HOMEKHELPER_E2E_RUNTIME='$runtime' bash -s" <<'REMOTE'
set -euo pipefail

readonly runtime="${HOMEKHELPER_E2E_RUNTIME:?missing runtime}"
readonly override_directory='/etc/systemd/system/homekhelperd.service.d'
readonly override_file="$override_directory/${runtime}-ui-e2e.conf"
# The UI deliberately has no arbitrary command field. Use an image whose declared default process
# remains alive so this browser flow verifies a real deployed service rather than a short-lived
# shell utility.
readonly image='docker.io/library/nginx:1.27.2-alpine'
readonly cookie_password=$(printf '%s' "$HOMEKHELPER_E2E_PASSWORD_BASE64" | base64 --decode)

export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
if test "$runtime" = docker; then
  runtime_package='docker.io'
else
  runtime_package='podman'
fi
apt-get install --yes --quiet "$runtime_package" chromium
if test "$runtime" = docker; then
  systemctl enable --now docker.service
fi
"$runtime" image inspect "$image" >/dev/null 2>&1 || "$runtime" pull --quiet "$image"
image_digest=$("$runtime" image inspect --format '{{index .RepoDigests 0}}' "$image")
test -n "$image_digest"

install --directory --mode 0755 "$override_directory"
if test "$runtime" = docker; then
  printf '[Service]\nEnvironment=HOMEKHELPER_DOCKER_RUNTIME=true\n' > "$override_file"
else
  printf '[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\n' > "$override_file"
fi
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
    "HOMEKHELPER_E2E_RUNTIME='$runtime' bash -s" <<'REMOTE'
set -euo pipefail
readonly runtime="${HOMEKHELPER_E2E_RUNTIME:?missing runtime}"
IFS= read -r password < /tmp/homekhelper-ui-container-input
IFS= read -r image < <(sed -n '2p' /tmp/homekhelper-ui-container-input)
rm -f /tmp/homekhelper-ui-container-input
cleanup() {
  "$runtime" rm --force browser-ui-container-e2e >/dev/null 2>&1 || true
  "$runtime" network rm browser-ui-container-network-e2e >/dev/null 2>&1 || true
  rm -f -- "/etc/systemd/system/homekhelperd.service.d/${runtime}-ui-e2e.conf"
  rmdir /etc/systemd/system/homekhelperd.service.d 2>/dev/null || true
  systemctl daemon-reload
  systemctl restart homekhelperd.service || true
}
trap cleanup EXIT
HOMEKHELPER_UI_PASSWORD="$password" HOMEKHELPER_UI_CONTAINER_IMAGE="$image" \
  HOMEKHELPER_UI_CONTAINER_RUNTIME="$runtime" \
  python3 /tmp/homekhelper-ui-browser-e2e.py
REMOTE

printf '%s\n' 'Container browser UI VM integration test passed.'
