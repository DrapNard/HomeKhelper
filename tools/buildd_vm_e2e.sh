#!/usr/bin/env bash
# Prove the authenticated generation intake path against the disposable Debian VM. The job uses
# install-only mode, so it never changes the active generation or touches disks/partitions.
set -euo pipefail

: "${HOMEKHELPER_RUN_BUILDD_VM_E2E:?set to 1 to run the disposable buildd VM test}"
[[ $HOMEKHELPER_RUN_BUILDD_VM_E2E == 1 ]] || { printf '%s\n' 'HOMEKHELPER_RUN_BUILDD_VM_E2E must be 1' >&2; exit 2; }

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly artifact_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-buildd-artifacts.XXXXXX")
readonly remote_root='/tmp/homekhelper-buildd-e2e'
readonly daemon_binary="/usr/local/libexec/homekhelperd-buildd-e2e-daemon-$$"
readonly worker_binary="/usr/local/libexec/homekhelper-buildd-e2e-worker-$$"
readonly privileged_binary="/usr/local/libexec/homekhelper-buildd-e2e-privileged-$$"
readonly corec_binary="/usr/local/libexec/homekhelper-buildd-e2e-corec-$$"
readonly daemon_payload="$artifact_root/homekhelperd"
readonly worker_payload="$artifact_root/homekhelper-buildd"
readonly privileged_payload="$artifact_root/homekhelper-privileged"
readonly corec_payload="$artifact_root/corec"

cleanup() {
    rm -rf -- "$artifact_root"
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        "rm -rf -- '$remote_root'" \
        >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [[ -n ${HOMEKHELPER_SIGNED_CANDIDATE_DIR:-} ]]; then
    readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
    tools/candidate_artifact.sh verify "$candidate_directory"
    readonly candidate_unpack_directory="$artifact_root/candidate"
    mkdir -- "$candidate_unpack_directory"
    tar --extract --file "$candidate_directory/candidate-artifact.tar" \
        --directory "$candidate_unpack_directory" --no-same-owner --no-same-permissions
    install --mode 0755 "$candidate_unpack_directory/target/release/homekhelperd" \
        "$daemon_payload"
    install --mode 0755 "$candidate_unpack_directory/target/debug/homekhelper-buildd" \
        "$worker_payload"
    install --mode 0755 "$candidate_unpack_directory/target/debug/homekhelper-privileged" \
        "$privileged_payload"
    install --mode 0755 "$candidate_unpack_directory/target/debug/corec" "$corec_payload"
else
    CARGO_BUILD_JOBS=1 cargo build --release --locked -p homekhelperd
    CARGO_BUILD_JOBS=1 cargo build --locked -p corec -p homekhelper-buildd -p homekhelper-privileged
    install --mode 0755 target/release/homekhelperd "$daemon_payload"
    install --mode 0755 target/debug/homekhelper-buildd "$worker_payload"
    install --mode 0755 target/debug/homekhelper-privileged "$privileged_payload"
    install --mode 0755 target/debug/corec "$corec_payload"
fi
openssl rand -out "$artifact_root/signing.key" 32
"$corec_payload" build --output "$artifact_root/generation" \
    --signing-key "$artifact_root/signing.key" >/dev/null
python3 - "$artifact_root/generation/generation.json" "$artifact_root/trusted.public" <<'PY'
import json
import sys
manifest = json.load(open(sys.argv[1], encoding='utf-8'))
open(sys.argv[2], 'w', encoding='ascii').write(manifest['signing_public_key'] + '\n')
PY

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "rm -rf -- '$remote_root' && install --directory --mode 0700 '$remote_root'"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    -r "$artifact_root/generation" "$artifact_root/trusted.public" "$daemon_payload" \
    "$worker_payload" "$privileged_payload" "$corec_payload" \
    "$ssh_target:$remote_root/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$remote_root' '$daemon_binary' '$worker_binary' '$privileged_binary' '$corec_binary'" <<'REMOTE'
set -euo pipefail
readonly root=$1
readonly daemon_binary=$2
readonly worker_binary=$3
readonly privileged_binary=$4
readonly corec_binary=$5
readonly cookie_jar=$(mktemp)
readonly state_root=$(mktemp -d /var/lib/homekhelper/buildd-e2e.XXXXXX)
readonly generation_root=$(mktemp -d /var/lib/homekhelper-generations/buildd-e2e.XXXXXX)
readonly results_root=$(mktemp -d /var/lib/homekhelper-buildd-results.XXXXXX)
readonly daemon_override='/etc/systemd/system/homekhelperd.service.d/buildd-e2e.conf'
readonly worker_override='/etc/systemd/system/homekhelper-buildd@.service.d/buildd-e2e.conf'
readonly privileged_override='/etc/systemd/system/homekhelper-privileged.service.d/buildd-e2e.conf'
csrf=''
diagnostic_job_id=''
override_installed=false
cleanup() {
  local status=$?
  if (( status != 0 )); then
    printf 'buildd E2E failure diagnostics (job %s):\n' "${diagnostic_job_id:-unknown}" >&2
    if [[ $diagnostic_job_id =~ ^[0-9a-fA-F-]{36}$ ]]; then
      journalctl --no-pager --output=short-precise \
        -u "homekhelper-buildd@$diagnostic_job_id.service" -n 80 >&2 || true
    fi
    journalctl --no-pager --output=short-precise -u homekhelperd.service -n 80 >&2 || true
    for path in "$state_root/build-inbox" "$generation_root" "$results_root"; do
      printf 'filesystem inventory: %s\n' "$path" >&2
      if [[ -e $path && ! -L $path ]]; then
        find "$path" -xdev -maxdepth 4 \
          -printf '%y %m %u:%g %s %p\n' 2>&1 | head -n 120 >&2 || true
      else
        printf '  absent or symlink\n' >&2
      fi
    done
  fi
  rm -f -- "$cookie_jar"
  if [ "$override_installed" = true ]; then
    rm -f -- "$daemon_override" "$worker_override" "$privileged_override"
    systemctl daemon-reload
    systemctl restart homekhelper-privileged.service >/dev/null 2>&1 || true
    systemctl restart homekhelperd.service >/dev/null 2>&1 || true
  fi
  rm -f -- "$daemon_binary" "$worker_binary" "$privileged_binary" "$corec_binary"
  rm -rf -- "$state_root" "$generation_root" "$results_root"
}
trap cleanup EXIT

# Isolate API authentication/job intake from any previous VM scenario. The worker drop-in keeps
# its fixed service aligned with that temporary daemon state root.
chown homekhelper:homekhelper "$state_root"
chmod 0700 "$state_root"
chmod 0755 "$generation_root"
chmod 0755 "$results_root"
install --owner root --group root --mode 0755 "$root/homekhelperd" "$daemon_binary"
install --owner root --group root --mode 0755 "$root/homekhelper-buildd" "$worker_binary"
install --owner root --group root --mode 0755 "$root/homekhelper-privileged" "$privileged_binary"
install --owner root --group root --mode 0755 "$root/corec" "$corec_binary"
install --directory --mode 0755 /etc/systemd/system/homekhelperd.service.d /etc/systemd/system/homekhelper-buildd@.service.d /etc/systemd/system/homekhelper-privileged.service.d
cat > "$daemon_override" <<EOF
[Service]
ExecStartPre=
ExecStart=
ExecStart=$daemon_binary
Environment=HOMEKHELPER_STATE_PATH=$state_root/homekhelper.db HOMEKHELPER_BUILD_RESULTS=$results_root HOMEKHELPER_DEV_BOOTSTRAP_AUTH=true
EOF
cat > "$worker_override" <<EOF
[Service]
ExecStart=
ExecStart=$worker_binary %i --inbox $state_root/build-inbox --generation-root $generation_root --trusted-public-key $generation_root/trusted-generation-public-key --state-subvolume $state_root --result-directory $results_root --corec $corec_binary
TimeoutStartSec=15min
ReadWritePaths=$state_root $generation_root $results_root
EOF
cat > "$privileged_override" <<EOF
[Service]
ExecStart=
ExecStart=$privileged_binary serve --socket /run/homekhelper/privileged.sock --allowed-user homekhelper
ExecStartPost=
ExecStartPost=$privileged_binary restore-startup-state
EOF
override_installed=true
systemctl daemon-reload
systemctl restart homekhelper-privileged.service
systemctl restart homekhelperd.service
for _ in $(seq 1 50); do
  if curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null; then break; fi
  sleep 0.1
done
curl --fail --show-error http://127.0.0.1:9080/api/v1/health >/dev/null

wait_for_job_state() {
  local job_id=$1
  local expected_state=$2
  local status
  local state
  for _ in $(seq 1 900); do
    status=$(curl --fail --silent --cookie "$cookie_jar" http://127.0.0.1:9080/api/v1/generations/jobs)
    state=$(STATUS="$status" JOB_ID="$job_id" python3 - <<'PY'
import json
import os
job = next(item for item in json.loads(os.environ['STATUS']) if item['id'] == os.environ['JOB_ID'])
print(job['state'])
PY
)
    if [[ $state == "$expected_state" ]]; then
      return 0
    fi
    if [[ $state == completed || $state == failed ]]; then
      printf 'generation job %s ended in %s; expected %s\n' "$job_id" "$state" "$expected_state" >&2
      return 1
    fi
    sleep 1
  done
  printf 'generation job %s did not reach %s within 15 minutes\n' "$job_id" "$expected_state" >&2
  return 1
}

# Trust material is root-owned and installed before the daemon uploads the untrusted artifact.
install --owner root --group root --mode 0644 "$root/trusted.public" "$generation_root/trusted-generation-public-key"
password=$(openssl rand -hex 24)
payload=$(printf '%s' "$password" | python3 -c 'import json,sys; print(json.dumps({"username":"buildd-e2e-admin","display_name":"Buildd E2E Admin","password":sys.stdin.read()}))')
curl --fail --silent --output /dev/null --header 'content-type: application/json' --data "$payload" http://127.0.0.1:9080/api/v1/auth/bootstrap
login=$(curl --fail --silent --cookie-jar "$cookie_jar" --header 'content-type: application/json' --data "$payload" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
test -n "$csrf"
job=$(curl --fail --silent --cookie "$cookie_jar" --header "x-csrf-token: $csrf" --header 'content-type: application/json' --data '{"activate":false}' http://127.0.0.1:9080/api/v1/generations/jobs)
job_id=$(printf '%s' "$job" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
diagnostic_job_id=$job_id

python3 - "$root/generation" "$job_id" "$cookie_jar" "$csrf" <<'PY'
import base64
import http.cookiejar
import json
import sys
import urllib.request
from pathlib import Path

source, job_id, cookie_path, csrf = map(Path, sys.argv[1:])
files = []
for path in source.rglob('*'):
    if path.is_file():
        files.append({'path': str(path.relative_to(source)), 'data_base64': base64.b64encode(path.read_bytes()).decode('ascii')})
payload = json.dumps({'files': files}).encode()
jar = http.cookiejar.MozillaCookieJar(str(cookie_path)); jar.load(ignore_discard=True, ignore_expires=True)
request = urllib.request.Request(
    f'http://127.0.0.1:9080/api/v1/generations/jobs/{job_id}/artifact',
    data=payload, method='PUT', headers={'content-type': 'application/json', 'x-csrf-token': str(csrf)},
)
with urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)).open(request, timeout=30) as response:
    assert response.status == 200
PY
# Validate the exact files accepted by the API before asking the privileged worker to copy them.
# This makes transfer or staging corruption distinct from a worker/corec verification failure.
"$corec_binary" verify "$state_root/build-inbox/$job_id/generation" \
  --trusted-public-key "$generation_root/trusted-generation-public-key"
start_response="$root/start-response-$job_id.json"
start_status=$(curl --silent --show-error --output "$start_response" \
  --write-out '%{http_code}' --cookie "$cookie_jar" \
  --header "x-csrf-token: $csrf" --request POST \
  "http://127.0.0.1:9080/api/v1/generations/jobs/$job_id/start")
printf 'generation start endpoint=/api/v1/generations/jobs/%s/start job=%s HTTP=%s\n' \
  "$job_id" "$job_id" "$start_status"
if [[ ! $start_status =~ ^2[0-9][0-9]$ ]]; then
  printf 'generation start response (first 1024 bytes):\n'
  head -c 1024 "$start_response" || true
  printf '\n'
  exit 22
fi
rm -f -- "$start_response"
wait_for_job_state "$job_id" completed
status=$(curl --fail --silent --cookie "$cookie_jar" http://127.0.0.1:9080/api/v1/generations/jobs)
generation_id=$(STATUS="$status" python3 - "$job_id" <<'PY'
import json
import os
import sys
jobs = json.loads(os.environ['STATUS'])
job = next(item for item in jobs if item['id'] == sys.argv[1])
assert job['state'] == 'completed', job
assert job['activate'] is False, job
assert job['generation_id'], job
print(job['generation_id'])
PY
)
test -f "$generation_root/$generation_id/generation.json"
test ! -e "$generation_root/current"

# A damaged signed payload must fail without changing the active generation. Put a symlink at
# the root-owned receipt path before starting the failure; the worker may replace the link entry
# atomically but must never follow it to modify the protected target.
cp -a "$root/generation" "$root/generation-invalid"
printf 'tamper' >> "$root/generation-invalid/bin/homekhelperd"
failed_job=$(curl --fail --silent --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data '{"activate":false}' \
    http://127.0.0.1:9080/api/v1/generations/jobs)
failed_job_id=$(printf '%s' "$failed_job" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
diagnostic_job_id=$failed_job_id
python3 - "$root/generation-invalid" "$failed_job_id" "$cookie_jar" "$csrf" <<'PY'
import base64
import http.cookiejar
import json
import sys
from pathlib import Path
from urllib.request import HTTPCookieProcessor, Request, build_opener

source, job_id, cookie_path, csrf = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
files = [
    {'path': str(path.relative_to(source)), 'data_base64': base64.b64encode(path.read_bytes()).decode('ascii')}
    for path in source.rglob('*') if path.is_file()
]
payload = json.dumps({'files': files}).encode()
jar = http.cookiejar.MozillaCookieJar(cookie_path)
jar.load(ignore_discard=True, ignore_expires=True)
request = Request(
    f'http://127.0.0.1:9080/api/v1/generations/jobs/{job_id}/artifact',
    data=payload, method='PUT',
    headers={'content-type': 'application/json', 'x-csrf-token': csrf},
)
with build_opener(HTTPCookieProcessor(jar)).open(request, timeout=30) as response:
    assert response.status == 200
PY
results="$results_root"
sentinel="$root/protected-sentinel"
receipt="$results/$failed_job_id.json"
printf 'keep this root-owned fixture intact' > "$sentinel"
ln -s "$sentinel" "$receipt"
failure_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    --cookie "$cookie_jar" --header "x-csrf-token: $csrf" --request POST \
    "http://127.0.0.1:9080/api/v1/generations/jobs/$failed_job_id/start")
# Queueing is asynchronous. The API accepts the job, then its durable state records the worker
# verification failure; it must never synchronously wait for the oneshot or overwrite the symlink.
test "$failure_status" = 200
wait_for_job_state "$failed_job_id" failed
test "$(cat "$sentinel")" = 'keep this root-owned fixture intact'
test ! -L "$receipt"
status=$(curl --fail --silent --cookie "$cookie_jar" http://127.0.0.1:9080/api/v1/generations/jobs)
STATUS="$status" JOB_ID="$failed_job_id" python3 - <<'PY'
import json, os
job = next(item for item in json.loads(os.environ['STATUS']) if item['id'] == os.environ['JOB_ID'])
assert job['state'] == 'failed', job
assert 'server journal' in job['message'], job
assert job['generation_id'], job
PY
test ! -e "$generation_root/current"
REMOTE

printf '%s\n' 'Signed generation buildd VM integration test passed.'
