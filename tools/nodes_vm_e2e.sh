#!/usr/bin/env bash
# Exercise nodes.core through the installed daemon API in the disposable Debian VM. This is a
# protocol integration test: a signed enrollment request is created, carried as JSON, then
# accepted after the receiver is configured as a different logical node. No transport, tunnel,
# external listener, host network, or host disk is involved.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13-v4}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"
readonly administrator_password="$HOMEKHELPER_VM_ADMIN_PASSWORD"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" root@127.0.0.1 \
    "HOMEKHELPER_VM_ADMIN_PASSWORD=$(printf '%q' "$administrator_password") bash -s" <<'REMOTE'
set -euo pipefail

readonly override_directory='/etc/systemd/system/homekhelperd.service.d'
readonly override_file="$override_directory/nodes-e2e.conf"
jar=''
cleanup() {
  rm -f -- "$override_file"
  rmdir "$override_directory" 2>/dev/null || true
  [ -n "$jar" ] && rm -f -- "$jar"
  systemctl daemon-reload
  systemctl restart homekhelperd.service || true
}
trap cleanup EXIT

install --directory --mode 0755 "$override_directory"
printf '[Service]\nEnvironment=HOMEKHELPER_NODES_ENABLED=true\n' > "$override_file"
systemctl daemon-reload
systemctl restart homekhelperd.service
for attempt in 1 2 3 4 5; do
  curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
  [ "$attempt" != 5 ] || { echo 'HomeKhelper did not become ready after enabling nodes' >&2; exit 1; }
  sleep 1
done

jar=$(mktemp)
login=$(curl --fail --silent --show-error --cookie-jar "$jar" \
  --header 'content-type: application/json' \
  --data "{\"username\":\"integration-admin\",\"password\":\"${HOMEKHELPER_VM_ADMIN_PASSWORD}\"}" \
  http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
test -n "$csrf"
post() {
  curl --fail --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "$2" \
    "http://127.0.0.1:9080/api/v1/plugins/$1"
}

plugins=$(curl --fail --silent --show-error --cookie "$jar" http://127.0.0.1:9080/api/v1/plugins)
printf '%s' "$plugins" | grep --quiet 'nodes.core'
printf '%s' "$plugins" | grep --quiet 'nodes.mesh'
printf '%s' "$plugins" | grep --quiet 'nodes.primary-secondary'
post 'nodes.core/operations/configure' '{"mode":"mesh","local_node_id":"vm-node-a","master_node_id":null}' >/dev/null
request=$(post 'nodes.core/operations/create_enrollment_request' '{}')
printf '%s' "$request" | python3 -c '
import json, sys
value = json.load(sys.stdin)
assert value["node_id"] == "vm-node-a"
assert len(value["identity_public_key"]) == 64
assert len(value["signature"]) == 128
'

# The second logical node receives exactly the serialized enrollment request. It has a distinct
# local node id, so acceptance verifies the signature and membership path rather than taking a
# self-enrollment shortcut.
post 'nodes.core/operations/configure' '{"mode":"mesh","local_node_id":"vm-node-b","master_node_id":null}' >/dev/null
post 'nodes.core/operations/accept_enrollment' "$request" | grep --quiet 'vm-node-a'
status=$(post 'nodes.core/operations/status' '{}')
printf '%s' "$status" | python3 -c '
import json, sys
value = json.load(sys.stdin)
assert value["configuration"]["local_node_id"] == "vm-node-b"
assert value["peers"] == [{"node_id": "vm-node-a", "identity_public_key": value["peers"][0]["identity_public_key"], "revoked": False}]
'

# An enrollment message may not be replayed after its signed expiry fields are altered.
tampered=$(printf '%s' "$request" | python3 -c 'import json,sys; x=json.load(sys.stdin); x["node_id"]="vm-node-c"; print(json.dumps(x))')
if post 'nodes.core/operations/accept_enrollment' "$tampered" >/dev/null 2>&1; then
  echo 'nodes.core accepted a tampered enrollment request' >&2
  exit 1
fi
post 'nodes.core/operations/revoke_peer' '{"node_id":"vm-node-a"}' | grep --quiet '"revoked":true'
post 'nodes.core/operations/status' '{}' | grep --quiet '"revoked":true'
REMOTE

printf '%s\n' 'Nodes VM integration test passed.'
