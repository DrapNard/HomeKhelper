#!/usr/bin/env bash
# Run a complete HTTPS Kanidm OIDC test only in an explicitly approved disposable VM.
set -euo pipefail

: "${HOMEKHELPER_RUN_KANIDM_VM_E2E:?set to 1 to provision Kanidm in the disposable VM}"
[[ $HOMEKHELPER_RUN_KANIDM_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_KANIDM_VM_E2E must be 1' >&2
    exit 2
}

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"

cargo build -p homekhelperd -p homectl
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -P "$ssh_port" \
    target/debug/homekhelperd target/debug/homectl \
    tools/ui_browser_vm_e2e.py tools/oidc_kanidm_vm_e2e.py \
    "$ssh_target:/tmp/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -p "$ssh_port" "$ssh_target" 'bash -s' <<'REMOTE'
set -euo pipefail

readonly test_root=$(mktemp -d /tmp/homekhelper-kanidm-e2e.XXXXXX)
readonly app_root=$(mktemp -d /var/lib/homekhelper-kanidm-e2e.XXXXXX)
readonly container_name="homekhelper-kanidm-e2e-$$"
readonly volume_name="homekhelper-kanidm-e2e-data-$$"
readonly tools_container_name="homekhelper-kanidm-tools-$$"
readonly issuer_port=$(( 20000 + ($$ % 10000) ))
readonly daemon_port=$(( 30000 + ($$ % 10000) ))
# Deliberately pinned after a successful integration run; never make this test depend on `latest`.
readonly kanidm_server_image='docker.io/kanidm/server@sha256:e45f00bd354c1fc1c06a4be484b4e87b094c431e78280f1d19e911815e63efb5'
readonly kanidm_tools_image='docker.io/kanidm/tools@sha256:144783fc589ac9611f6149f54f95d0d9472c1bf6078e7ed5781be441bcca7d24'

cleanup() {
  [[ -f $app_root/daemon.pid ]] && kill "$(cat "$app_root/daemon.pid")" 2>/dev/null || true
  pkill -f "^$app_root/homekhelperd$" 2>/dev/null || true
  docker rm -f "$tools_container_name" >/dev/null 2>&1 || true
  docker rm -f "$container_name" >/dev/null 2>&1 || true
  docker volume rm "$volume_name" >/dev/null 2>&1 || true
  rm -rf -- "$test_root" "$app_root"
}
finish() {
  status=$?
  cleanup
  exit "$status"
}
trap finish EXIT

command -v docker >/dev/null || {
  apt-get update >/dev/null
  apt-get install --yes docker.io >/dev/null
  systemctl enable --now docker
}
command -v certutil >/dev/null || {
  apt-get update >/dev/null
  apt-get install --yes libnss3-tools >/dev/null
}
# Keep the pinned tools-image download and extraction outside the interactive login timeout.
# Pulling this image on a one-core host can take several minutes and must not consume the time
# reserved for the Kanidm server's first-login database/index initialization.
docker pull "$kanidm_tools_image" >/dev/null

cat > "$test_root/server.toml" <<EOF
version = "2"
bindaddress = "0.0.0.0:8443"
domain = "localhost"
origin = "https://localhost:${issuer_port}"
db_path = "/data/kanidm.db"
tls_chain = "/data/chain.pem"
tls_key = "/data/key.pem"
EOF
docker volume create "$volume_name" >/dev/null
docker create --name "$container_name" --restart=no -p "127.0.0.1:${issuer_port}:8443" \
  -v "$volume_name:/data" "$kanidm_server_image" >/dev/null
docker cp "$test_root/server.toml" "$container_name:/data/server.toml"
docker run --rm -v "$volume_name:/data" "$kanidm_server_image" \
  kanidmd cert-generate >/dev/null
docker start "$container_name" >/dev/null
for _ in $(seq 1 45); do
  curl --fail --silent --insecure "https://localhost:${issuer_port}/status" >/dev/null && break
  sleep 1
done
curl --fail --silent --insecure "https://localhost:${issuer_port}/status" >/dev/null

# The Kanidm CLI uses a TTY-only password prompt. Its generated credential remains in this
# process and is never emitted to stdout, command arguments, or a persistent shell history.
admin_password=$(docker exec "$container_name" kanidmd recover-account idm_admin 2>&1 |
  sed -n 's/.*new_password: "\([^"]*\)".*/\1/p' | tail -1)
test -n "$admin_password"
export HOMEKHELPER_KANIDM_TEST_ROOT="$test_root"
export HOMEKHELPER_KANIDM_ADMIN_PASSWORD="$admin_password"
export HOMEKHELPER_KANIDM_ISSUER_PORT="$issuer_port"
export HOMEKHELPER_KANIDM_SERVER_CONTAINER="$container_name"
export HOMEKHELPER_KANIDM_TOOLS_IMAGE="$kanidm_tools_image"
export HOMEKHELPER_KANIDM_TOOLS_CONTAINER="$tools_container_name"
python3 - <<'PY'
import os
import pty
import re
import select
import subprocess
import time

root = os.environ["HOMEKHELPER_KANIDM_TEST_ROOT"]
args = [
    "docker", "run", "--rm", "-it", "--name", os.environ["HOMEKHELPER_KANIDM_TOOLS_CONTAINER"], "--network", "host",
    "-v", f"{root}/kanidm-config:/root/.config/kanidm",
    "-v", f"{root}/kanidm-cache:/root/.cache",
    os.environ["HOMEKHELPER_KANIDM_TOOLS_IMAGE"], "kanidm", "login",
    "-H", f"https://localhost:{os.environ['HOMEKHELPER_KANIDM_ISSUER_PORT']}",
    "-D", "idm_admin", "--accept-invalid-certs", "--debug",
]
os.makedirs(f"{root}/kanidm-cache", exist_ok=True)
open(f"{root}/kanidm-config", "w", encoding="utf-8").close()
pid, fd = pty.fork()
if pid == 0:
    os.execvp(args[0], args)
buffer = b""
sent = False
# The acceptance laboratory pins the whole host to one logical CPU. Kanidm may also reindex a
# fresh database before completing its first password authentication, so allow that migration to
# finish while still bounding a wedged CLI. The pinned tools image is pulled before this timer.
login_timeout = int(os.environ.get("HOMEKHELPER_KANIDM_LOGIN_TIMEOUT_SECONDS", "180"))
if not 30 <= login_timeout <= 900:
    raise SystemExit("Kanidm login timeout must be between 30 and 900 seconds")
deadline = time.monotonic() + login_timeout
while time.monotonic() < deadline:
    ready, _, _ = select.select([fd], [], [], 1)
    if not ready:
        continue
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    buffer = (buffer + data)[-8192:]
    prompt_text = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", buffer).lower()
    if not sent and re.search(rb"(?:enter\s+)?password\s*:\s*$", prompt_text):
        # The password prompt is forwarded through Docker's attach stream. Give the Docker
        # client a moment to finish switching its local PTY into raw mode before writing; an
        # immediate write can be echoed by the outer PTY and discarded during that transition.
        time.sleep(0.25)
        os.write(fd, os.environ["HOMEKHELPER_KANIDM_ADMIN_PASSWORD"].encode() + b"\n")
        sent = True
if time.monotonic() >= deadline:
    os.kill(pid, 15)
    password = os.environ["HOMEKHELPER_KANIDM_ADMIN_PASSWORD"].encode()
    diagnostic = buffer[-1024:].replace(password, b"<redacted>")
    message = "after password entry" if sent else "before password prompt"
    print(f"Kanidm login output {message}: " + repr(diagnostic), flush=True)
    logs = subprocess.run(
        ["docker", "logs", "--tail", "80", os.environ["HOMEKHELPER_KANIDM_SERVER_CONTAINER"]],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    safe_logs = logs.stdout + logs.stderr
    print("Kanidm server logs at login timeout:\n" + safe_logs.replace(password.decode(), "<redacted>"), flush=True)
    raise SystemExit("Kanidm administrative login timed out")
_, status = os.waitpid(pid, 0)
if status or not sent:
    raise SystemExit("Kanidm administrative login failed")
PY
unset HOMEKHELPER_KANIDM_ADMIN_PASSWORD
unset HOMEKHELPER_KANIDM_ISSUER_PORT
unset HOMEKHELPER_KANIDM_TOOLS_IMAGE
unset HOMEKHELPER_KANIDM_TOOLS_CONTAINER

cli=(docker run --rm --network host \
  -v "$test_root/kanidm-config:/root/.config/kanidm" \
  -v "$test_root/kanidm-cache:/root/.cache" \
  "$kanidm_tools_image" kanidm)
"${cli[@]}" group create homekhelper_users -H "https://localhost:${issuer_port}" --accept-invalid-certs >/dev/null 2>&1
"${cli[@]}" group add-members homekhelper_users idm_admin -H "https://localhost:${issuer_port}" --accept-invalid-certs >/dev/null 2>&1
"${cli[@]}" system oauth2 create homekhelper 'HomeKhelper Test' "http://127.0.0.1:${daemon_port}" \
  -H "https://localhost:${issuer_port}" --accept-invalid-certs >/dev/null 2>&1
"${cli[@]}" system oauth2 add-redirect-url homekhelper \
  "http://127.0.0.1:${daemon_port}/api/v1/auth/oidc/kanidm/callback" \
  -H "https://localhost:${issuer_port}" --accept-invalid-certs >/dev/null 2>&1
"${cli[@]}" system oauth2 update-scope-map homekhelper homekhelper_users email openid profile groups \
  -H "https://localhost:${issuer_port}" --accept-invalid-certs >/dev/null 2>&1
client_secret=$("${cli[@]}" system oauth2 show-basic-secret homekhelper \
  -H "https://localhost:${issuer_port}" --accept-invalid-certs 2>/dev/null | tail -n 1)
test -n "$client_secret"

docker cp "$container_name:/data/chain.pem" "$test_root/oidc-chain.pem"
# Chromium needs the CA, not the leaf certificate first in Kanidm's chain file.
awk 'BEGIN { count = 0 } /BEGIN CERTIFICATE/ { count++; selected = (count == 2) } selected { print } /END CERTIFICATE/ && selected { exit }' \
  "$test_root/oidc-chain.pem" > "$test_root/oidc-browser-ca.pem"
openssl x509 -in "$test_root/oidc-browser-ca.pem" -noout -text | grep -A1 'Basic Constraints' | grep -q 'CA:TRUE'
printf '%s' "$admin_password" > "$test_root/idp-password"
chmod 0600 "$test_root/idp-password"

chown homekhelper:homekhelper "$app_root"
install -o homekhelper -g homekhelper -m 0755 /tmp/homekhelperd "$app_root/homekhelperd"
install -o homekhelper -g homekhelper -m 0755 /tmp/homectl "$app_root/homectl"
install -o homekhelper -g homekhelper -m 0644 "$test_root/oidc-chain.pem" "$app_root/oidc-ca.pem"
printf '%s' "$client_secret" | runuser -u homekhelper -- "$app_root/homectl" secret put \
  oidc.client-secret kanidm --state-path "$app_root/homekhelper.db" >/dev/null
runuser -u homekhelper -- env \
  HOMEKHELPER_LISTEN="127.0.0.1:${daemon_port}" \
  HOMEKHELPER_STATE_PATH="$app_root/homekhelper.db" \
  HOMEKHELPER_MANAGED_SHARE_ROOT="$app_root/shares" \
  HOMEKHELPER_OIDC_PROVIDER_ID=kanidm \
  HOMEKHELPER_OIDC_ISSUER="https://localhost:${issuer_port}/oauth2/openid/homekhelper" \
  HOMEKHELPER_OIDC_CLIENT_ID=homekhelper \
  HOMEKHELPER_OIDC_REDIRECT_URI="http://127.0.0.1:${daemon_port}/api/v1/auth/oidc/kanidm/callback" \
  HOMEKHELPER_OIDC_CLIENT_SECRET_KEY=kanidm \
  HOMEKHELPER_OIDC_CA_CERTIFICATE="$app_root/oidc-ca.pem" \
  nohup "$app_root/homekhelperd" > "$app_root/daemon.log" 2>&1 &
echo $! > "$app_root/daemon.pid"
for _ in $(seq 1 30); do
  curl --fail --silent "http://127.0.0.1:${daemon_port}/api/v1/auth/status" >/dev/null && break
  sleep 1
done
curl --fail --silent "http://127.0.0.1:${daemon_port}/api/v1/auth/status" >/dev/null
bootstrap_password=$(openssl rand -base64 30 | tr -d '\n' | tr '/+' 'AZ')
bootstrap_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header 'content-type: application/json' \
  --data "{\"username\":\"recovery-admin\",\"display_name\":\"Recovery Admin\",\"password\":\"$bootstrap_password\"}" \
  "http://127.0.0.1:${daemon_port}/api/v1/auth/bootstrap")
test "$bootstrap_status" = 201

HOMEKHELPER_OIDC_BASE_URL="http://127.0.0.1:${daemon_port}" \
HOMEKHELPER_OIDC_ISSUER_ORIGIN="https://localhost:${issuer_port}" \
HOMEKHELPER_OIDC_CA_CERTIFICATE="$test_root/oidc-browser-ca.pem" \
HOMEKHELPER_OIDC_TEST_PASSWORD_FILE="$test_root/idp-password" \
python3 /tmp/oidc_kanidm_vm_e2e.py
REMOTE

printf '%s\n' 'Reproducible Kanidm HTTPS OIDC VM integration test passed.'
