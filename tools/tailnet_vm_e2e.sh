#!/usr/bin/env bash
# Exercise the optional Tailnet policy bridge against a real client enrolled in the local
# loopback-only Headscale control plane. This never changes host networking or disks.
set -euo pipefail

readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly artifact_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-tailnet-artifacts.XXXXXX")
readonly artifact_name=$(basename "$artifact_root")
readonly remote_root='/tmp/homekhelper-tailnet-e2e'
readonly headscale_image="${HOMEKHELPER_HEADSCALE_IMAGE:-ghcr.io/juanfont/headscale:0.29.3}"
readonly tailscale_image="${HOMEKHELPER_TAILSCALE_IMAGE:-tailscale/tailscale:v1.102.3}"

cleanup() {
    rm -rf -- "$artifact_root"
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        "docker rm --force homekhelper-headscale-e2e homekhelper-tailscale-e2e >/dev/null 2>&1 || true; rm -rf -- '$remote_root'" \
        >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [[ -n ${HOMEKHELPER_SIGNED_CANDIDATE_DIR:-} ]]; then
    [[ -d $HOMEKHELPER_SIGNED_CANDIDATE_DIR && ! -L $HOMEKHELPER_SIGNED_CANDIDATE_DIR ]] || {
        printf '%s\n' 'verified candidate directory must be a real directory' >&2
        exit 2
    }
    readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
    "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
    tar --extract --to-stdout --file "$candidate_directory/candidate-artifact.tar" \
        -- target/debug/homekhelperd > "$artifact_root/homekhelperd"
else
    nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true \
        cargo build --offline --locked --jobs 1 -p homekhelperd
    install --mode 0755 "$project_root/target/debug/homekhelperd" \
        "$artifact_root/homekhelperd"
fi
chmod 0755 "$artifact_root/homekhelperd"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "rm -rf -- '$remote_root' && install --directory --mode 0755 '$remote_root'"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$artifact_root/homekhelperd" "$ssh_target:$remote_root/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$remote_root' '$headscale_image' '$tailscale_image'" <<'REMOTE'
set -euo pipefail
trap 'printf "Tailnet VM setup failed at line %s\\n" "$LINENO" >&2' ERR
readonly root=$1
readonly headscale_image=$2
readonly tailscale_image=$3
readonly port=19080
readonly headscale_port=18080
readonly status_json="$root/tailscale-status.json"
readonly status_command="$root/tailscale-status"
readonly daemon_log="$root/daemon.log"
daemon_pid=''

cleanup() {
  status=$?
  if [ -n "$daemon_pid" ]; then
    kill "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null || true
  fi
  if [ "$status" -ne 0 ] && [ -f "$daemon_log" ]; then
    sed -n '1,120p' "$daemon_log" >&2
  fi
  if [ "$status" -ne 0 ]; then
    docker logs --tail 80 homekhelper-headscale-e2e >&2 || true
    docker logs --tail 80 homekhelper-tailscale-e2e >&2 || true
  fi
  docker rm --force homekhelper-tailscale-e2e homekhelper-headscale-e2e >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT

# The Headscale and Tailscale containers use host networking but bind only to the VM loopback
# address. Capture the client CLI's authenticated status as an unprivileged-readable fixture;
# the production daemon normally invokes the same locally installed CLI directly.
docker rm --force homekhelper-tailscale-e2e homekhelper-headscale-e2e >/dev/null 2>&1 || true
install --directory --mode 0700 "$root/headscale"
cat > "$root/headscale/config.yaml" <<EOF
server_url: http://127.0.0.1:$headscale_port
listen_addr: 127.0.0.1:$headscale_port
metrics_listen_addr: 127.0.0.1:19090
grpc_listen_addr: 127.0.0.1:50443
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
dns:
  override_local_dns: false
  nameservers:
    global: []
  magic_dns: false
  base_domain: e2e.test
derp:
  server:
    enabled: false
  urls: []
  paths:
    - /etc/headscale/derp.yaml
log:
  format: text
  level: warn
policy:
  mode: file
  path: /etc/headscale/acl.hujson
EOF
printf '%s\n' '{}' > "$root/headscale/acl.hujson"
cat > "$root/headscale/derp.yaml" <<'EOF'
regions:
  999:
    regionid: 999
    regioncode: homekhelper-e2e
    regionname: HomeKhelper E2E
    nodes:
      - name: 999a
        regionid: 999
        hostname: 127.0.0.1
        ipv4: 127.0.0.1
EOF
docker run --detach --name homekhelper-headscale-e2e --network host \
  --volume "$root/headscale/config.yaml:/etc/headscale/config.yaml:ro" \
  --volume "$root/headscale/acl.hujson:/etc/headscale/acl.hujson:ro" \
  --volume "$root/headscale/derp.yaml:/etc/headscale/derp.yaml:ro" \
  --volume "$root/headscale/data:/var/lib/headscale" \
  "$headscale_image" serve >/dev/null
for _ in $(seq 1 30); do
  if curl --silent --fail "http://127.0.0.1:$headscale_port/health" >/dev/null; then
    break
  fi
  sleep 1
done
curl --silent --fail "http://127.0.0.1:$headscale_port/health" >/dev/null
user_id=$(docker exec homekhelper-headscale-e2e headscale users create e2e --output json \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["id"])')
test -n "$user_id"
auth_key=$(docker exec homekhelper-headscale-e2e headscale preauthkeys create \
  --user "$user_id" --reusable --expiration 1h --output json \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["key"])')
test -n "$auth_key"
docker run --detach --name homekhelper-tailscale-e2e --network host \
  --volume "$root/tailscale:/var/lib/tailscale" \
  --env TS_STATE_DIR=/var/lib/tailscale \
  --env TS_USERSPACE=true \
  --env "TS_AUTHKEY=$auth_key" \
  --env "TS_EXTRA_ARGS=--login-server=http://127.0.0.1:$headscale_port" \
  "$tailscale_image" >/dev/null
for _ in $(seq 1 30); do
  if docker exec homekhelper-tailscale-e2e tailscale status --json 2>/dev/null \
    | python3 -c 'import json, sys; raise SystemExit(0 if json.load(sys.stdin).get("BackendState") == "Running" else 1)'; then
    break
  fi
  sleep 1
done
docker inspect --format '{{.State.Running}}' homekhelper-headscale-e2e | grep --fixed-strings --quiet true
docker inspect --format '{{.State.Running}}' homekhelper-tailscale-e2e | grep --fixed-strings --quiet true
docker exec homekhelper-tailscale-e2e tailscale status --json > "$status_json"
chmod 0644 "$status_json"
printf '%s\n' 'validated running Headscale client'

python3 - "$status_json" <<'PY'
import ipaddress
import json
import sys

status = json.load(open(sys.argv[1], encoding='utf-8'))
if status.get('BackendState') != 'Running':
    raise SystemExit('Tailscale client is not connected to Headscale')
self_node = status.get('Self') or {}
ips = [ipaddress.ip_address(value) for value in self_node.get('TailscaleIPs', [])]
if not any(value in ipaddress.ip_network('100.64.0.0/10') for value in ips):
    raise SystemExit('Headscale client did not receive a CGNAT Tailnet address')
node_id = self_node.get('ID')
if not isinstance(node_id, str) or not node_id:
    raise SystemExit('Headscale status has no stable local node identity')
PY

cat > "$status_command" <<EOF
#!/bin/sh
test "\$#" = 2 && test "\$1" = status && test "\$2" = --json || exit 64
exec /bin/cat "$status_json"
EOF
chmod 0755 "$status_command"
install --directory --mode 0755 "$root/state"
chown -R homekhelper:homekhelper "$root/state"

runuser -u homekhelper -- env \
  HOMEKHELPER_LISTEN="127.0.0.1:$port" \
  HOMEKHELPER_STATE_PATH="$root/state/homekhelper.db" \
  HOMEKHELPER_MANAGED_SHARE_ROOT="$root/state/shares" \
  HOMEKHELPER_EXTERNAL_TLS=true \
  HOMEKHELPER_TRUSTED_PROXY_IPS=127.0.0.1 \
  HOMEKHELPER_TAILNET_POLICY=true \
  HOMEKHELPER_TAILNET_STATUS_COMMAND="$status_command" \
  "$root/homekhelperd" > "$daemon_log" 2>&1 &
daemon_pid=$!
for _ in $(seq 1 40); do
  if curl --silent --fail "http://127.0.0.1:$port/api/v1/health" >/dev/null; then
    break
  fi
  sleep 1
done
curl --silent --fail "http://127.0.0.1:$port/api/v1/health" >/dev/null
printf '%s\n' 'started isolated Tailnet daemon'

readonly administrator='tailnet-bootstrap-admin'
readonly administrator_password=$(openssl rand -hex 24)
bootstrap_payload=$(python3 - "$administrator" "$administrator_password" <<'PY'
import json
import sys
print(json.dumps({'username': sys.argv[1], 'display_name': 'Tailnet Bootstrap Administrator',
                  'password': sys.argv[2]}))
PY
)
curl --silent --show-error --fail --header 'content-type: application/json' --data "$bootstrap_payload" \
  "http://127.0.0.1:$port/api/v1/auth/bootstrap" >/dev/null
administrator_headers="$root/administrator.headers"
administrator_login=$(curl --silent --show-error --fail --dump-header "$administrator_headers" \
  --header 'content-type: application/json' --data "$bootstrap_payload" \
  "http://127.0.0.1:$port/api/v1/auth/login")
administrator_cookie=$(sed -n 's/^set-cookie: \(homekhelper_session=[^;]*\).*/\1/Ip' "$administrator_headers" | tail -n 1)
administrator_csrf=$(printf '%s' "$administrator_login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
test -n "$administrator_cookie"
test -n "$administrator_csrf"
printf '%s\n' 'bootstrapped an isolated administrator session'

readonly username='tailnet-context-e2e'
readonly password=$(openssl rand -hex 24)
readonly rule_id='tailnet-headscale-login'
user_payload=$(python3 - "$username" "$password" <<'PY'
import json
import sys
print(json.dumps({'username': sys.argv[1], 'display_name': 'Tailnet Context E2E',
                  'password': sys.argv[2], 'administrator': False}))
PY
)
curl --silent --show-error --fail --header "cookie: $administrator_cookie" \
  --header "x-csrf-token: $administrator_csrf" --header 'content-type: application/json' --data "$user_payload" \
  "http://127.0.0.1:$port/api/v1/users" >/dev/null
printf '%s\n' 'created unprivileged Tailnet test user'

login_headers="$root/login.headers"
login_payload=$(python3 - "$username" "$password" <<'PY'
import json
import sys
print(json.dumps({'username': sys.argv[1], 'password': sys.argv[2]}))
PY
)
curl --silent --show-error --fail --dump-header "$login_headers" --output /dev/null \
  --header 'content-type: application/json' --data "$login_payload" \
  "http://127.0.0.1:$port/api/v1/auth/login"
cookie=$(sed -n 's/^set-cookie: \(homekhelper_session=[^;]*\).*/\1/Ip' "$login_headers" | tail -n 1)
test -n "$cookie"
printf '%s\n' 'authenticated unprivileged Tailnet test user'
node=$(python3 - "$status_json" <<'PY'
import json
import sys
self_node = json.load(open(sys.argv[1], encoding='utf-8')).get('Self') or {}
print('node:' + self_node['ID'])
PY
)
rule_payload=$(python3 - "$rule_id" "$node" <<'PY'
import json
import sys
print(json.dumps({
  'id': sys.argv[1], 'priority': 100,
  'subject': {'context': {'key': 'network_node', 'value': sys.argv[2]}},
  'resource': 'audit', 'action': 'audit.view', 'effect': 'allow',
}))
PY
)
curl --silent --show-error --fail --header "cookie: $administrator_cookie" \
  --header "x-csrf-token: $administrator_csrf" --header 'content-type: application/json' --data "$rule_payload" \
  "http://127.0.0.1:$port/api/v1/policy/rules" >/dev/null
printf '%s\n' 'installed node-context ACL rule'

# The exact direct peer is the configured loopback TLS proxy. It supplies a single source IP;
# the daemon independently resolves that address through the real Headscale client's status.
allowed_body="$root/allowed.json"
allowed=$(curl --silent --output "$allowed_body" --write-out '%{http_code}' --header "cookie: $cookie" \
  --header 'x-forwarded-for: 100.64.0.1' "http://127.0.0.1:$port/api/v1/audit")
if [ "$allowed" != 200 ]; then
  printf 'verified Tailnet node request returned HTTP %s: ' "$allowed" >&2
  sed -n '1p' "$allowed_body" >&2
  exit 1
fi
printf '%s\n' 'accepted verified Headscale node identity'

# A different Tailnet address and a client-supplied internal header must not inherit the grant.
unknown=$(curl --silent --output /dev/null --write-out '%{http_code}' --header "cookie: $cookie" \
  --header 'x-forwarded-for: 100.64.0.2' "http://127.0.0.1:$port/api/v1/audit")
if [ "$unknown" != 403 ]; then
  printf 'unknown Tailnet source returned HTTP %s\n' "$unknown" >&2
  exit 1
fi
printf '%s\n' 'rejected unknown Tailnet node identity'
spoofed=$(curl --silent --output /dev/null --write-out '%{http_code}' --header "cookie: $cookie" \
  --header 'x-homekhelper-trusted-source-ip: 100.64.0.1' "http://127.0.0.1:$port/api/v1/audit")
if [ "$spoofed" != 403 ]; then
  printf 'spoofed internal source header returned HTTP %s\n' "$spoofed" >&2
  exit 1
fi
printf '%s\n' 'rejected spoofed Tailnet identity'
REMOTE

printf '%s\n' 'Tailnet/Headscale VM integration test passed.'
