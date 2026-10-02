#!/usr/bin/env bash
# Prove the Nodes HTTPS control plane between two disposable Debian VMs. The VMs communicate
# only through a QEMU socket LAN (192.168.250.0/24); the host receives no route or listener
# other than each VM's loopback-only SSH forward. This test intentionally creates temporary
# certificates and API credentials, and deletes both VM roots when it exits.
set -euo pipefail

: "${HOMEKHELPER_NODES_MULTIVM_PROVISION:?set to 1 to provision two disposable Nodes VMs}"
[[ $HOMEKHELPER_NODES_MULTIVM_PROVISION == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_NODES_MULTIVM_PROVISION must be 1' >&2
    exit 2
}

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly run_id="${HOMEKHELPER_NODES_MULTIVM_RUN_ID:-$$}"
readonly vm_a_root="${HOMEKHELPER_NODES_MULTIVM_VM_A_ROOT:-/tmp/homekhelper-nodes-a-$run_id}"
readonly vm_b_root="${HOMEKHELPER_NODES_MULTIVM_VM_B_ROOT:-/tmp/homekhelper-nodes-b-$run_id}"
readonly vm_a_port="${HOMEKHELPER_NODES_MULTIVM_VM_A_SSH_PORT:-2241}"
readonly vm_b_port="${HOMEKHELPER_NODES_MULTIVM_VM_B_SSH_PORT:-2242}"
readonly lan_port="${HOMEKHELPER_NODES_MULTIVM_LAN_PORT:-25260}"
readonly administrator_password=$(openssl rand -base64 24 | tr -d '\n')
readonly certificate_directory=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-nodes-certificates.XXXXXX")

cleanup_vm() {
    local vm_root=$1 ssh_port=$2
    if [[ -f $vm_root/id_ed25519 && -f $vm_root/known_hosts ]]; then
        ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=yes \
            -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" -p "$ssh_port" \
            root@127.0.0.1 'shutdown -h now' >/dev/null 2>&1 || true
    fi
    if [[ -s $vm_root/qemu.pid ]] && kill -0 "$(<"$vm_root/qemu.pid")" 2>/dev/null; then
        kill "$(<"$vm_root/qemu.pid")" 2>/dev/null || true
    fi
    if [[ -s $vm_root/swtpm.pid ]] && kill -0 "$(<"$vm_root/swtpm.pid")" 2>/dev/null; then
        kill "$(<"$vm_root/swtpm.pid")" 2>/dev/null || true
    fi
    rm -rf -- "$vm_root"
}
cleanup() {
    cleanup_vm "$vm_b_root" "$vm_b_port"
    cleanup_vm "$vm_a_root" "$vm_a_port"
    rm -rf -- "$certificate_directory"
}
trap cleanup EXIT

[[ ! -e $vm_a_root && ! -e $vm_b_root ]] || {
    printf '%s\n' 'refusing to reuse a Nodes test VM root; choose new roots or remove old disposable VMs' >&2
    exit 2
}

ssh_vm() {
    local vm_root=$1 ssh_port=$2
    shift 2
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" -p "$ssh_port" \
        root@127.0.0.1 "$@"
}

copy_to_vm() {
    local vm_root=$1 ssh_port=$2 source=$3 destination=$4
    scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" -P "$ssh_port" \
        "$source" "root@127.0.0.1:$destination"
}

provision() {
    local vm_root=$1 vm_name=$2 ssh_port=$3 mode=$4 address=$5 mac=$6
    HOMEKHELPER_PROVISION_VM=1 HOMEKHELPER_VM_ROOT="$vm_root" HOMEKHELPER_VM_NAME="$vm_name" \
        HOMEKHELPER_VM_HOSTNAME="$vm_name" HOMEKHELPER_VM_SSH_PORT="$ssh_port" \
        HOMEKHELPER_VM_LAN_MODE="$mode" HOMEKHELPER_VM_LAN_PORT="$lan_port" \
        HOMEKHELPER_VM_LAN_ADDRESS="$address" HOMEKHELPER_VM_LAN_MAC="$mac" \
        "$root_directory/tools/provision_debian13_vm.sh"
}

install_vm() {
    local vm_root=$1 ssh_port=$2
    HOMEKHELPER_VM_ROOT="$vm_root" HOMEKHELPER_VM_SSH_PORT="$ssh_port" \
        "$root_directory/tools/install_vm_e2e.sh"
}

generate_certificates() {
    openssl req -x509 -new -nodes -newkey rsa:2048 -days 1 -sha256 \
        -keyout "$certificate_directory/ca.key" -out "$certificate_directory/ca.pem" \
        -subj '/CN=HomeKhelper Nodes E2E CA' >/dev/null 2>&1
    for node in a b; do
        local address
        [[ $node == a ]] && address=192.168.250.1 || address=192.168.250.2
        openssl req -new -nodes -newkey rsa:2048 -sha256 \
            -keyout "$certificate_directory/$node.key" -out "$certificate_directory/$node.csr" \
            -subj "/CN=nodes-$node.e2e" >/dev/null 2>&1
        printf 'subjectAltName=IP:%s\n' "$address" > "$certificate_directory/$node.ext"
        openssl x509 -req -in "$certificate_directory/$node.csr" -CA "$certificate_directory/ca.pem" \
            -CAkey "$certificate_directory/ca.key" -CAcreateserial -days 1 -sha256 \
            -extfile "$certificate_directory/$node.ext" -out "$certificate_directory/$node.pem" >/dev/null 2>&1
    done
}

configure_vm() {
    local vm_root=$1 ssh_port=$2 node=$3 address=$4
    copy_to_vm "$vm_root" "$ssh_port" "$certificate_directory/ca.pem" /etc/homekhelper-nodes-ca.pem
    copy_to_vm "$vm_root" "$ssh_port" "$certificate_directory/$node.pem" /etc/homekhelper-nodes.pem
    copy_to_vm "$vm_root" "$ssh_port" "$certificate_directory/$node.key" /etc/homekhelper-nodes.key
    ssh_vm "$vm_root" "$ssh_port" "ADDRESS=$(printf '%q' "$address") PASSWORD=$(printf '%q' "$administrator_password") bash -s" <<'REMOTE'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet nginx
install --directory --mode 0755 /etc/systemd/system/homekhelperd.service.d
cat > /etc/systemd/system/homekhelperd.service.d/nodes-multivm-e2e.conf <<'EOF'
[Service]
Environment=HOMEKHELPER_NODES_ENABLED=true
Environment=HOMEKHELPER_NODES_TRANSPORT_CA_CERTIFICATE=/etc/homekhelper-nodes-ca.pem
EOF
cat > /etc/nginx/sites-available/homekhelper-nodes-e2e <<EOF
server {
    listen ${ADDRESS}:9443 ssl;
    ssl_certificate /etc/homekhelper-nodes.pem;
    ssl_certificate_key /etc/homekhelper-nodes.key;
    location / { proxy_pass http://127.0.0.1:9080; }
}
EOF
rm -f -- /etc/nginx/sites-enabled/default
ln -s /etc/nginx/sites-available/homekhelper-nodes-e2e /etc/nginx/sites-enabled/homekhelper-nodes-e2e
nginx -t
systemctl daemon-reload
systemctl restart nginx.service homekhelperd.service
for attempt in 1 2 3 4 5; do
    curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
    [ "$attempt" != 5 ] || { echo 'daemon did not become ready' >&2; exit 1; }
    sleep 1
done
curl --fail --silent --show-error --header 'content-type: application/json' \
    --data "$(python3 - "$PASSWORD" <<'PY'
import json, sys
print(json.dumps({'username': 'nodes-admin', 'display_name': 'Nodes Administrator', 'password': sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/bootstrap >/dev/null
REMOTE
}

post_vm() {
    local vm_root=$1 ssh_port=$2 operation=$3 payload=$4
    local encoded
    encoded=$(printf '%s' "$payload" | base64 -w 0)
    ssh_vm "$vm_root" "$ssh_port" "OPERATION=$(printf '%q' "$operation") PAYLOAD_B64=$(printf '%q' "$encoded") PASSWORD=$(printf '%q' "$administrator_password") bash -s" <<'REMOTE'
set -euo pipefail
jar=$(mktemp)
trap 'rm -f -- "$jar"' EXIT
login=$(curl --fail --silent --show-error --cookie-jar "$jar" --header 'content-type: application/json' \
  --data "$(python3 - "$PASSWORD" <<'PY'
import json, sys
print(json.dumps({'username': 'nodes-admin', 'password': sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
printf '%s' "$PAYLOAD_B64" | base64 -d | curl --fail --silent --show-error --cookie "$jar" \
  --header "x-csrf-token: $csrf" --header 'content-type: application/json' --data-binary @- \
  "http://127.0.0.1:9080/api/v1/plugins/nodes.core/operations/$OPERATION"
REMOTE
}

token_for_vm() {
    local vm_root=$1 ssh_port=$2
    ssh_vm "$vm_root" "$ssh_port" "PASSWORD=$(printf '%q' "$administrator_password") bash -s" <<'REMOTE'
set -euo pipefail
jar=$(mktemp)
trap 'rm -f -- "$jar"' EXIT
login=$(curl --fail --silent --show-error --cookie-jar "$jar" --header 'content-type: application/json' \
  --data "$(python3 - "$PASSWORD" <<'PY'
import json, sys
print(json.dumps({'username': 'nodes-admin', 'password': sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
curl --fail --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" \
  --request POST http://127.0.0.1:9080/api/v1/auth/tokens | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"], end="")'
REMOTE
}

put_transport_token() {
    local vm_root=$1 ssh_port=$2 secret_key=$3 token=$4
    printf '%s' "$token" | ssh_vm "$vm_root" "$ssh_port" \
        "runuser -u homekhelper -- /usr/bin/homectl secret put nodes.transport $(printf '%q' "$secret_key") --state-path /var/lib/homekhelper/homekhelper.db >/dev/null"
}

printf '%s\n' 'Provisioning isolated Nodes control-plane VMs...'
provision "$vm_a_root" homekhelper-nodes-a "$vm_a_port" listen 192.168.250.1/24 52:54:00:25:00:01
provision "$vm_b_root" homekhelper-nodes-b "$vm_b_port" connect 192.168.250.2/24 52:54:00:25:00:02
install_vm "$vm_a_root" "$vm_a_port"
install_vm "$vm_b_root" "$vm_b_port"
generate_certificates
configure_vm "$vm_a_root" "$vm_a_port" a 192.168.250.1
configure_vm "$vm_b_root" "$vm_b_port" b 192.168.250.2

# The private CA is trusted only by the two daemon transports; the HTTPS proxy itself is bound to
# the QEMU-only guest addresses. Verify that each direction reaches the peer before using tokens.
ssh_vm "$vm_a_root" "$vm_a_port" 'curl --fail --silent --cacert /etc/homekhelper-nodes-ca.pem https://192.168.250.2:9443/api/v1/health >/dev/null'
ssh_vm "$vm_b_root" "$vm_b_port" 'curl --fail --silent --cacert /etc/homekhelper-nodes-ca.pem https://192.168.250.1:9443/api/v1/health >/dev/null'

post_vm "$vm_a_root" "$vm_a_port" configure '{"mode":"mesh","local_node_id":"node-a","master_node_id":null}' >/dev/null
post_vm "$vm_b_root" "$vm_b_port" configure '{"mode":"mesh","local_node_id":"node-b","master_node_id":null}' >/dev/null

# Exchange the first identities through the regular authenticated API. Transport configuration is
# intentionally impossible before this enrollment: each saved transport must name an active peer.
enrollment_a=$(post_vm "$vm_a_root" "$vm_a_port" create_enrollment_request '{}')
enrollment_b=$(post_vm "$vm_b_root" "$vm_b_port" create_enrollment_request '{}')
post_vm "$vm_b_root" "$vm_b_port" accept_enrollment "$enrollment_a" | grep --quiet 'node-a'
post_vm "$vm_a_root" "$vm_a_port" accept_enrollment "$enrollment_b" | grep --quiet 'node-b'

token_a=$(token_for_vm "$vm_a_root" "$vm_a_port")
token_b=$(token_for_vm "$vm_b_root" "$vm_b_port")
[[ -n $token_a && -n $token_b ]] || { echo 'could not mint node API credentials' >&2; exit 1; }
put_transport_token "$vm_a_root" "$vm_a_port" node-b-api "$token_b"
put_transport_token "$vm_b_root" "$vm_b_port" node-a-api "$token_a"
post_vm "$vm_a_root" "$vm_a_port" configure_transport '{"node_id":"node-b","endpoint":"https://192.168.250.2:9443/","credential_secret_key":"node-b-api"}' >/dev/null
post_vm "$vm_b_root" "$vm_b_port" configure_transport '{"node_id":"node-a","endpoint":"https://192.168.250.1:9443/","credential_secret_key":"node-a-api"}' >/dev/null

# This uses the actual HTTPS NodeTransport (rather than serializing an enrollment locally) and
# proves bearer credentials, custom CA trust and receiving API authorization work together.
post_vm "$vm_a_root" "$vm_a_port" send_enrollment '{"node_id":"node-b"}' | grep --quiet 'node-a'

# Promote A to the primary and B to a secondary, then deliver a signed policy snapshot over the
# same transport. Empty rules are intentional: they prove the control path without altering ACLs.
post_vm "$vm_a_root" "$vm_a_port" configure '{"mode":"master_slave","local_node_id":"node-a","master_node_id":"node-a"}' >/dev/null
post_vm "$vm_b_root" "$vm_b_port" configure '{"mode":"master_slave","local_node_id":"node-b","master_node_id":"node-a"}' >/dev/null
post_vm "$vm_a_root" "$vm_a_port" sync_policy_to_peer '{"node_id":"node-b","sequence":1}' | grep --quiet '"authority_node_id":"node-a"'

# Endpoint discovery is advisory only. Verify delivery, selection by the receiving node, and the
# explicit failure signal that withdraws it without changing enrollment or policy.
post_vm "$vm_a_root" "$vm_a_port" publish_endpoint_to_peer '{"node_id":"node-b","resource":"app:demo","endpoint":"https://192.168.250.1:9443/demo","latency_millis":7}' >/dev/null
selected=$(post_vm "$vm_b_root" "$vm_b_port" select_endpoint '{"resource":"app:demo"}')
printf '%s' "$selected" | grep --quiet '"node_id":"node-a"'
post_vm "$vm_b_root" "$vm_b_port" report_endpoint_failure '{"node_id":"node-a","resource":"app:demo"}' | grep --quiet '"withdrawn":true'
[[ $(post_vm "$vm_b_root" "$vm_b_port" select_endpoint '{"resource":"app:demo"}') == null ]] || {
    echo 'failed endpoint remained selectable after withdrawal' >&2
    exit 1
}

printf '%s\n' 'Nodes two-VM HTTPS enrollment, policy sync, and endpoint failover test passed.'
