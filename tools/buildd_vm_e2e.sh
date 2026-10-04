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

cleanup() {
    rm -rf -- "$artifact_root"
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        "rm -rf -- '$remote_root'" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cargo build --release --locked -p homekhelperd
cargo build --locked -p corec
install --directory --mode 0755 "$artifact_root/generation/bin" "$artifact_root/generation/web"
install --mode 0755 target/release/homekhelperd "$artifact_root/generation/bin/homekhelperd"
cp -R web/. "$artifact_root/generation/web/"
openssl rand -out "$artifact_root/signing.key" 32
target/debug/corec build --output "$artifact_root/generation" --signing-key "$artifact_root/signing.key" >/dev/null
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
    -r "$artifact_root/generation" "$artifact_root/trusted.public" "$ssh_target:$remote_root/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$remote_root'" <<'REMOTE'
set -euo pipefail
readonly root=$1
readonly generation_root='/var/lib/homekhelper-generations'
readonly cookie_jar=$(mktemp)
readonly state_root='/var/lib/homekhelper/buildd-e2e'
readonly daemon_override='/etc/systemd/system/homekhelperd.service.d/buildd-e2e.conf'
readonly worker_override='/etc/systemd/system/homekhelper-buildd@.service.d/buildd-e2e.conf'
csrf=''
override_installed=false
cleanup() {
  rm -f -- "$cookie_jar"
  if [ "$override_installed" = true ]; then
    rm -f -- "$daemon_override" "$worker_override"
    systemctl daemon-reload
    systemctl restart homekhelperd.service >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# Isolate API authentication/job intake from any previous VM scenario. The worker drop-in keeps
# its fixed service aligned with that temporary daemon state root.
install --directory --owner homekhelper --group homekhelper --mode 0700 "$state_root"
install --directory --mode 0755 /etc/systemd/system/homekhelperd.service.d /etc/systemd/system/homekhelper-buildd@.service.d
cat > "$daemon_override" <<EOF
[Service]
Environment=HOMEKHELPER_STATE_PATH=$state_root/homekhelper.db HOMEKHELPER_DEV_BOOTSTRAP_AUTH=true
EOF
cat > "$worker_override" <<EOF
[Service]
ExecStart=
ExecStart=/usr/bin/homekhelper-buildd %i --inbox $state_root/build-inbox
ReadWritePaths=$state_root
EOF
override_installed=true
systemctl daemon-reload
systemctl restart homekhelperd.service
curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null

# Trust material is root-owned and installed before the daemon uploads the untrusted artifact.
install --owner root --group root --mode 0644 "$root/trusted.public" "$generation_root/trusted-generation-public-key"
password=$(openssl rand -hex 24)
payload=$(printf '%s' "$password" | python3 -c 'import json,sys; print(json.dumps({"username":"buildd-e2e-admin","display_name":"Buildd E2E Admin","password":sys.stdin.read()}))')
login=$(curl --fail --silent --cookie-jar "$cookie_jar" --header 'content-type: application/json' --data "$payload" http://127.0.0.1:9080/api/v1/auth/bootstrap)
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
test -n "$csrf"
job=$(curl --fail --silent --cookie "$cookie_jar" --header "x-csrf-token: $csrf" --header 'content-type: application/json' --data '{"activate":false}' http://127.0.0.1:9080/api/v1/generations/jobs)
job_id=$(printf '%s' "$job" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')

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
curl --fail --silent --output /dev/null --cookie "$cookie_jar" --header "x-csrf-token: $csrf" --request POST "http://127.0.0.1:9080/api/v1/generations/jobs/$job_id/start"
status=$(curl --fail --silent --cookie "$cookie_jar" http://127.0.0.1:9080/api/v1/generations/jobs)
printf '%s' "$status" | python3 - "$job_id" <<'PY'
import json
import sys
jobs = json.load(sys.stdin)
job = next(item for item in jobs if item['id'] == sys.argv[1])
assert job['state'] == 'completed', job
assert job['activate'] is False, job
assert job['generation_id'], job
PY
test -f "$generation_root/$(printf '%s' "$status" | python3 - "$job_id" <<'PY'
import json
import sys
jobs = json.load(sys.stdin)
print(next(item for item in jobs if item['id'] == sys.argv[1])['generation_id'])
PY
)/generation.json"
test ! -e "$generation_root/current"
REMOTE

printf '%s\n' 'Signed generation buildd VM integration test passed.'
