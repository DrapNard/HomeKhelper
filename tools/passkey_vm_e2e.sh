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

readonly source_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
daemon_binary="$source_root/target/debug/homekhelperd"
homectl_binary="$source_root/target/debug/homectl"
candidate_stage=''
cleanup_candidate_stage() {
  if [[ -n $candidate_stage ]]; then
    rm -rf -- "$candidate_stage"
  fi
}
trap cleanup_candidate_stage EXIT

if [[ -n ${HOMEKHELPER_SIGNED_CANDIDATE_DIR:-} ]]; then
  [[ -d $HOMEKHELPER_SIGNED_CANDIDATE_DIR && ! -L $HOMEKHELPER_SIGNED_CANDIDATE_DIR ]] || {
    printf '%s\n' 'verified candidate path must be a real directory' >&2
    exit 2
  }
  readonly candidate_directory="$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)"
  readonly candidate_commit="$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")"
  [[ -n $candidate_commit && $candidate_commit == "$(git -C "$source_root" rev-parse HEAD)" ]] || {
    printf '%s\n' 'verified candidate commit does not match the current checkout' >&2
    exit 2
  }
  readonly allowed_cpus="$(awk '/^Cpus_allowed_list:/ { print $2 }' /proc/self/status)"
  readonly verify_cpu="${allowed_cpus%%[-,]*}"
  [[ $verify_cpu =~ ^[0-9]+$ ]] || {
    printf '%s\n' 'cannot select one allowed CPU for verified candidate verification' >&2
    exit 2
  }
  nice -n 19 taskset -c "$verify_cpu" "$source_root/tools/candidate_artifact.sh" verify "$candidate_directory"
  candidate_stage="$(mktemp -d "${TMPDIR:-/var/tmp}/homekhelper-passkey-candidate.XXXXXXXX")"
  chmod 0700 "$candidate_stage"
  for binary in homekhelperd homectl; do
    artifact_path="target/debug/$binary"
    expected_count="$(awk -v path="$artifact_path" '$2 == path { count += 1 } END { print count + 0 }' \
      "$candidate_directory/artifacts.sha256")"
    expected_digest="$(awk -v path="$artifact_path" '$2 == path { print $1 }' \
      "$candidate_directory/artifacts.sha256")"
    [[ $expected_count == 1 && $expected_digest =~ ^[0-9a-f]{64}$ ]] || {
      printf 'verified candidate inventory must contain one digest for %s\n' "$artifact_path" >&2
      exit 2
    }
    extracted_binary="$candidate_stage/$binary"
    tar --extract --to-stdout --file "$candidate_directory/candidate-artifact.tar" -- "$artifact_path" \
      > "$extracted_binary"
    actual_digest="$(sha256sum -- "$extracted_binary" | cut -d ' ' -f 1)"
    [[ $actual_digest == "$expected_digest" ]] || {
      printf 'verified candidate payload digest mismatch for %s\n' "$artifact_path" >&2
      exit 2
    }
    # The enclosing staging directory is private; preserve executable mode for the exact
    # verified payloads before SCP, which otherwise copies their non-executable extraction mode.
    chmod 0700 "$extracted_binary"
  done
  daemon_binary="$candidate_stage/homekhelperd"
  homectl_binary="$candidate_stage/homectl"
  printf 'Running passkey and browser-recovery flow against verified candidate %s\n' "$candidate_commit"
else
  env CARGO_BUILD_JOBS=1 cargo build -p homekhelperd -p homectl
fi

readonly daemon_digest="$(sha256sum -- "$daemon_binary" | cut -d ' ' -f 1)"
readonly homectl_digest="$(sha256sum -- "$homectl_binary" | cut -d ' ' -f 1)"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
  "$daemon_binary" "$homectl_binary" tools/ui_browser_vm_e2e.py tools/passkey_browser_vm_e2e.py "$ssh_target:/tmp/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "bash -s -- '$daemon_digest' '$homectl_digest'" <<'REMOTE'
set -euo pipefail
readonly expected_daemon_digest="$1"
readonly expected_homectl_digest="$2"
test_root=''
app_root=''
cleanup() {
  local status=$?
  trap - EXIT HUP INT TERM
  if [[ -n ${test_root:-} && -f $test_root/nginx.conf ]]; then
    nginx -c "$test_root/nginx.conf" -p "$test_root" -s quit >/dev/null 2>&1 || true
  fi
  if [[ -n ${app_root:-} && -f $app_root/daemon.pid ]]; then
    kill "$(cat "$app_root/daemon.pid")" 2>/dev/null || true
  fi
  if [[ -n ${test_root:-} ]]; then rm -rf -- "$test_root"; fi
  if [[ -n ${app_root:-} ]]; then rm -rf -- "$app_root"; fi
  rm -f -- /tmp/homekhelperd /tmp/homectl /tmp/ui_browser_vm_e2e.py /tmp/passkey_browser_vm_e2e.py
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
printf '%s\n' "$expected_daemon_digest  /tmp/homekhelperd" "$expected_homectl_digest  /tmp/homectl" \
  | sha256sum --check --status
readonly test_root=$(mktemp -d /tmp/homekhelper-passkey-e2e.XXXXXX)
readonly app_root=$(mktemp -d /var/lib/homekhelper-passkey-e2e.XXXXXX)
readonly port_offset=$(( $$ % 10000 ))
readonly daemon_port=$(( 20000 + port_offset ))
readonly https_port=$(( 30000 + port_offset ))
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
