#!/usr/bin/env bash
# Run a complete HTTPS WebAuthn test only in the disposable Debian VM.
set -euo pipefail

: "${HOMEKHELPER_RUN_PASSKEY_VM_E2E:?set to 1 to run the disposable VM passkey test}"
[[ $HOMEKHELPER_RUN_PASSKEY_VM_E2E == 1 ]] || { printf '%s\n' 'HOMEKHELPER_RUN_PASSKEY_VM_E2E must be 1' >&2; exit 2; }

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"

env CARGO_BUILD_JOBS=1 cargo build -p homekhelperd -p homectl
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
  target/debug/homekhelperd target/debug/homectl tools/ui_browser_vm_e2e.py tools/passkey_browser_vm_e2e.py "$ssh_target:/tmp/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" 'bash -s' <<'REMOTE'
set -euo pipefail
readonly test_root=$(mktemp -d /tmp/homekhelper-passkey-e2e.XXXXXX)
readonly app_root=$(mktemp -d /var/lib/homekhelper-passkey-e2e.XXXXXX)
readonly port_offset=$(( $$ % 10000 ))
readonly daemon_port=$(( 20000 + port_offset ))
readonly https_port=$(( 30000 + port_offset ))
cleanup() {
  nginx -c "$test_root/nginx.conf" -p "$test_root" -s quit >/dev/null 2>&1 || true
  [[ -f $app_root/daemon.pid ]] && kill "$(cat "$app_root/daemon.pid")" 2>/dev/null || true
  rm -rf -- "$test_root" "$app_root"
}
trap cleanup EXIT
export DEBIAN_FRONTEND=noninteractive
# The browser E2E runs the daemon as the exact unprivileged service identity used by the package.
# Provision only that account on a pristine guest, then fail closed if an existing account differs.
if ! getent group homekhelper >/dev/null; then
  groupadd --system homekhelper
fi
if ! getent passwd homekhelper >/dev/null; then
  useradd --system --gid homekhelper --home-dir /nonexistent --shell /usr/sbin/nologin homekhelper
fi
IFS=: read -r account_name _ account_uid account_gid _ account_home account_shell \
  < <(getent passwd homekhelper)
IFS=: read -r group_name _ service_gid _ < <(getent group homekhelper)
[[ $account_name == homekhelper && $group_name == homekhelper ]] || {
  printf '%s\n' 'The passkey VM service identity lookup returned an unexpected account or group.' >&2
  exit 1
}
[[ $account_uid =~ ^[0-9]+$ && $account_uid -ge 1 && $account_uid -le 999 ]] || {
  printf '%s\n' 'The passkey VM service account must have a non-root system UID (1–999).' >&2
  exit 1
}
[[ $account_gid =~ ^[0-9]+$ && $account_gid == "$service_gid" && $account_gid -ge 1 && $account_gid -le 999 ]] || {
  printf '%s\n' 'The passkey VM service account must use its matching system group as primary group.' >&2
  exit 1
}
[[ $account_home == /nonexistent && $account_shell == /usr/sbin/nologin ]] || {
  printf '%s\n' 'The passkey VM service account must have no home access and a non-login shell.' >&2
  exit 1
}
command -v certutil >/dev/null || { apt-get update >/dev/null; apt-get install --yes libnss3-tools >/dev/null; }
command -v nginx >/dev/null || { apt-get update >/dev/null; apt-get install --yes nginx >/dev/null; }
# The virtual-authenticator flow is browser-level coverage.  A newly provisioned Debian VM does
# not include Chromium, so install it in the guest when needed rather than relying on another
# optional UI test having run first.
command -v chromium >/dev/null || { apt-get update >/dev/null; apt-get install --yes chromium >/dev/null; }
openssl req -x509 -new -nodes -newkey rsa:2048 -keyout "$test_root/key.pem" -out "$test_root/cert.pem" \
  -days 1 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' >/dev/null 2>&1
cat > "$test_root/nginx.conf" <<EOF
pid $test_root/nginx.pid;
events { worker_connections 32; }
http { server { listen 127.0.0.1:$https_port ssl; ssl_certificate $test_root/cert.pem; ssl_certificate_key $test_root/key.pem; location / { proxy_pass http://127.0.0.1:$daemon_port; proxy_set_header Host \$http_host; } } }
EOF
chown homekhelper:homekhelper "$app_root"
install -o homekhelper -g homekhelper -m 0755 /tmp/homekhelperd "$app_root/homekhelperd"
runuser -u homekhelper -- env HOMEKHELPER_LISTEN="127.0.0.1:$daemon_port" HOMEKHELPER_STATE_PATH="$app_root/homekhelper.db" HOMEKHELPER_MANAGED_SHARE_ROOT="$app_root/shares" HOMEKHELPER_EXTERNAL_TLS=true HOMEKHELPER_WEBAUTHN_RP_ID=localhost HOMEKHELPER_WEBAUTHN_ORIGIN="https://localhost:$https_port" HOMEKHELPER_WEBAUTHN_RP_NAME=HomeKhelper nohup "$app_root/homekhelperd" > "$app_root/daemon.log" 2>&1 &
echo $! > "$app_root/daemon.pid"
for _ in $(seq 1 30); do curl --fail --silent "http://127.0.0.1:$daemon_port/api/v1/health" >/dev/null && break; sleep 1; done
nginx -c "$test_root/nginx.conf" -p "$test_root"
password=$(openssl rand -base64 30)
bootstrap=$(python3 - "$password" <<'PY'
import json
import sys
print(json.dumps({"username": "passkey-test", "display_name": "Passkey Test", "password": sys.argv[1]}))
PY
)
bootstrap_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header 'content-type: application/json' --data "$bootstrap" \
  "http://127.0.0.1:$daemon_port/api/v1/auth/bootstrap")
test "$bootstrap_status" = 201
recovery_code=$(/tmp/homectl recovery issue-browser-code passkey-test \
  --state-path "$app_root/homekhelper.db" \
  --i-understand-this-issues-a-password-reset-code)
[[ $recovery_code =~ ^[A-Fa-f0-9]{64}$ ]]
HOMEKHELPER_PASSKEY_BASE_URL="https://localhost:$https_port" \
  HOMEKHELPER_PASSKEY_CA_CERTIFICATE="$test_root/cert.pem" \
  HOMEKHELPER_PASSKEY_TEST_PASSWORD="$password" \
  HOMEKHELPER_PASSKEY_RECOVERY_CODE="$recovery_code" \
  python3 /tmp/passkey_browser_vm_e2e.py
REMOTE
printf '%s\n' 'Reproducible HTTPS passkey VM integration test passed.'
