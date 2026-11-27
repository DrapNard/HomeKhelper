#!/usr/bin/env bash
# Run the Docker Hub App Store through a real Chromium UI in the disposable Debian guest.
set -euo pipefail

readonly root_directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly password_file="${HOMEKHELPER_DOCKER_HUB_ADMIN_PASSWORD_FILE:-${vm_root}/.integration-admin-password}"
readonly guest_script="/run/homekhelper-docker-hub-browser-${$}.py"

[[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] || {
  printf '%s\n' 'Docker Hub browser E2E allows SSH only through the disposable VM loopback forward.' >&2
  exit 2
}
[[ -r $ssh_key && -r $known_hosts ]] || {
  printf 'The prepared VM is missing under %s.\n' "$vm_root" >&2
  exit 2
}

ssh_vm() {
  ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
}
scp_vm() {
  scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" "$@"
}
cleanup_guest_script() {
  ssh_vm "python3 -c 'from pathlib import Path; Path(\"$guest_script\").unlink(missing_ok=True)'" \
    >/dev/null 2>&1 || true
}
trap cleanup_guest_script EXIT

if [[ ! -s $password_file ]]; then
  (umask 077 && openssl rand -hex 32 > "$password_file")
fi
readonly password_base64="$(base64 < "$password_file" | tr -d '\n')"

# Prepare only the disposable guest. Podman performs registry HTTPS egress from guest user-mode
# networking; host networking and storage are not modified.
ssh_vm "HOMEKHELPER_TEST_PASSWORD_B64='$password_base64' bash -s" <<'REMOTE_SETUP'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet podman nftables aardvark-dns chromium chromium-driver python3-selenium curl
install --directory --mode 0755 /etc/systemd/system/homekhelperd.service.d
printf '%s\n' '[Service]' 'Environment=HOMEKHELPER_PODMAN_RUNTIME=true' \
  > /etc/systemd/system/homekhelperd.service.d/docker-hub-browser-e2e.conf
systemctl daemon-reload
systemctl restart homekhelperd.service
for attempt in $(seq 1 30); do
  if curl --fail --silent --show-error --connect-timeout 1 --max-time 2 \
    http://127.0.0.1:9080/api/v1/health >/dev/null 2>&1; then break; fi
  sleep 1
done
curl --fail --silent --show-error http://127.0.0.1:9080/api/v1/health >/dev/null
password="$(printf '%s' "$HOMEKHELPER_TEST_PASSWORD_B64" | base64 --decode)"
payload="$(python3 -c 'import json,sys; print(json.dumps({"username":"integration-admin","display_name":"Integration Administrator","password":sys.argv[1]}))' "$password")"
status="$(curl --silent --show-error --output /run/homekhelper-bootstrap-response.json \
  --write-out '%{http_code}' --header 'content-type: application/json' --data "$payload" \
  http://127.0.0.1:9080/api/v1/auth/bootstrap)"
if [[ $status == 201 ]]; then
  printf '%s\n' 'Created the integration administrator in the disposable VM.'
elif [[ $status == 400 ]]; then
  login_status="$(curl --silent --show-error --output /run/homekhelper-login-response.json \
    --write-out '%{http_code}' --header 'content-type: application/json' --data "$payload" \
    http://127.0.0.1:9080/api/v1/auth/login)"
  [[ $login_status == 200 ]] || { printf 'Existing integration account login failed: HTTP %s\n' "$login_status" >&2; exit 1; }
else
  printf 'Unexpected administrator bootstrap status: HTTP %s\n' "$status" >&2
  cat /run/homekhelper-bootstrap-response.json >&2
  exit 1
fi
REMOTE_SETUP

scp_vm "$root_directory/tools/docker_hub_store_browser_vm_e2e.py" \
  "$ssh_target:$guest_script"
ssh_vm "chmod 0700 '$guest_script'; HOMEKHELPER_UI_PASSWORD=\$(printf '%s' '$password_base64' | base64 --decode) python3 '$guest_script'"
