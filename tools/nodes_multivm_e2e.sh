#!/usr/bin/env bash
# Prove the Nodes HTTPS control plane between two disposable Debian VMs. The VMs communicate
# only through a QEMU socket LAN (192.168.250.0/24); the host receives no route or listener
# other than each VM's loopback-only SSH forward. VM roots may live in /tmp or /dev/shm so the
# bounded overlays can avoid host /tmp tmpfs quotas. This test intentionally creates temporary
# certificates and API credentials, and deletes both VM roots when it exits.
set -euo pipefail

: "${HOMEKHELPER_NODES_MULTIVM_PROVISION:?set to 1 to provision two disposable Nodes VMs}"
[[ $HOMEKHELPER_NODES_MULTIVM_PROVISION == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_NODES_MULTIVM_PROVISION must be 1' >&2
    exit 2
}

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly run_id="${HOMEKHELPER_NODES_MULTIVM_RUN_ID:-$$}"
readonly vm_a_root_requested="${HOMEKHELPER_NODES_MULTIVM_VM_A_ROOT:-/tmp/homekhelper-nodes-a-$run_id}"
readonly vm_b_root_requested="${HOMEKHELPER_NODES_MULTIVM_VM_B_ROOT:-/tmp/homekhelper-nodes-b-$run_id}"
command -v realpath >/dev/null || {
    printf '%s\n' 'realpath is required to validate disposable VM roots' >&2
    exit 1
}
[[ $run_id =~ ^[A-Za-z0-9._-]{1,64}$ ]] || {
    printf '%s\n' 'Nodes multi-VM run ID contains unsupported characters' >&2
    exit 2
}
readonly vm_a_root=$(realpath --canonicalize-missing -- "$vm_a_root_requested")
readonly vm_b_root=$(realpath --canonicalize-missing -- "$vm_b_root_requested")
[[ $vm_a_root =~ ^(/tmp|/dev/shm)/homekhelper-nodes-a-[A-Za-z0-9._-]+$ ]] || {
    printf '%s\n' 'VM A root must be a direct disposable child of /tmp or /dev/shm' >&2
    exit 2
}
[[ $vm_b_root =~ ^(/tmp|/dev/shm)/homekhelper-nodes-b-[A-Za-z0-9._-]+$ ]] || {
    printf '%s\n' 'VM B root must be a direct disposable child of /tmp or /dev/shm' >&2
    exit 2
}
readonly vm_a_port="${HOMEKHELPER_NODES_MULTIVM_VM_A_SSH_PORT:-2241}"
readonly vm_b_port="${HOMEKHELPER_NODES_MULTIVM_VM_B_SSH_PORT:-2242}"
readonly lan_port="${HOMEKHELPER_NODES_MULTIVM_LAN_PORT:-25260}"
readonly administrator_password=$(openssl rand -base64 24 | tr -d '\n')
readonly certificate_directory=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-nodes-certificates.XXXXXX")

cleanup_vm() {
    local vm_root=$1 ssh_port=$2 status=$3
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
    if [[ $status == 0 ]]; then
        rm -rf -- "$vm_root"
    else
        printf 'preserving disposable Nodes VM evidence after failure: %s\n' "$vm_root" >&2
    fi
}
cleanup() {
    local status=$?
    cleanup_vm "$vm_b_root" "$vm_b_port" "$status"
    cleanup_vm "$vm_a_root" "$vm_a_port" "$status"
    rm -rf -- "$certificate_directory"
    return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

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

restrict_guest_egress() {
    local vm_root=$1 ssh_port=$2
    ssh_vm "$vm_root" "$ssh_port" bash -s <<'REMOTE'
set -euo pipefail
for command in iptables ip6tables; do
    command -v "$command" >/dev/null || {
        printf 'required guest firewall command is missing: %s\n' "$command" >&2
        exit 1
    }
done
# The QEMU user-mode NIC provides the only external route. Restrict that interface to DNS,
# HTTPS, and replies to the loopback-forwarded host SSH session. The private Nodes socket LAN
# is a separate interface and remains available for inter-node HTTPS and API traffic.
iptables -I OUTPUT 1 -o ens3 -p tcp -s 10.0.2.15 --sport 22 -d 10.0.2.2 -j ACCEPT
iptables -I OUTPUT 2 -o ens3 -p udp -d 10.0.2.3 --dport 53 -j ACCEPT
iptables -I OUTPUT 3 -o ens3 -p tcp -d 10.0.2.3 --dport 53 -j ACCEPT
iptables -I OUTPUT 4 -o ens3 -p tcp --dport 443 -j ACCEPT
iptables -I OUTPUT 5 -o ens3 -j REJECT
ip6tables -I OUTPUT 1 -o ens3 -p udp --dport 53 -j ACCEPT
ip6tables -I OUTPUT 2 -o ens3 -p tcp --dport 53 -j ACCEPT
ip6tables -I OUTPUT 3 -o ens3 -p tcp --dport 443 -j ACCEPT
ip6tables -I OUTPUT 4 -o ens3 -j REJECT
REMOTE
}

ensure_debian_apt_https() {
    local vm_root=$1 ssh_port=$2
    ssh_vm "$vm_root" "$ssh_port" bash -s <<'REMOTE'
set -euo pipefail
python3 - <<'PY'
from pathlib import Path
import re

apt = Path('/etc/apt')
sources = [apt / 'sources.list', *sorted((apt / 'sources.list.d').glob('*.list')),
           *sorted((apt / 'sources.list.d').glob('*.sources'))]
for path in sources:
    if not path.is_file() or path.is_symlink():
        continue
    text = path.read_text(encoding='utf-8')
    text = re.sub(
        r'(?i)http://(?=(?:deb|security)\.debian\.org(?:/|\b))',
        'https://',
        text,
    )
    if re.search(r'(?i)http://', text):
        raise SystemExit(f'refusing non-HTTPS APT source in {path}')
    path.write_text(text, encoding='utf-8')
PY
REMOTE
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
    if HOMEKHELPER_VM_ROOT="$vm_root" HOMEKHELPER_VM_SSH_PORT="$ssh_port" \
        "$root_directory/tools/install_vm_e2e.sh"; then
        return 0
    else
        local status=$?
        printf '\n--- installer failure evidence from %s ---\n' "$vm_root" >&2
        ssh_vm "$vm_root" "$ssh_port" bash -s <<'REMOTE' >&2 || true
set +e
systemctl status --no-pager homekhelper-privileged.service homekhelperd.service
journalctl -b --no-pager -n 160 -u homekhelper-privileged.service -u homekhelperd.service
journalctl -k -b --no-pager -n 80
df -hT /
REMOTE
        return "$status"
    fi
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
    local vm_root=$1 ssh_port=$2 node=$3 address=$4 power_mock=${5:-0}
    [[ $power_mock == 0 || $power_mock == 1 ]] || {
        printf '%s\n' 'power mock selector must be 0 or 1' >&2
        exit 2
    }
    copy_to_vm "$vm_root" "$ssh_port" "$certificate_directory/ca.pem" /etc/homekhelper-nodes-ca.pem
    copy_to_vm "$vm_root" "$ssh_port" "$certificate_directory/$node.pem" /etc/homekhelper-nodes.pem
    copy_to_vm "$vm_root" "$ssh_port" "$certificate_directory/$node.key" /etc/homekhelper-nodes.key
    if [[ $power_mock == 1 ]]; then
        copy_to_vm "$vm_root" "$ssh_port" "$root_directory/tools/nodes_e2e_power_mock.py" \
            /usr/local/libexec/homekhelper-nodes-e2e-power-mock.py
    fi
    ensure_debian_apt_https "$vm_root" "$ssh_port"
    ssh_vm "$vm_root" "$ssh_port" "ADDRESS=$(printf '%q' "$address") PASSWORD=$(printf '%q' "$administrator_password") POWER_MOCK=$(printf '%q' "$power_mock") bash -s" <<'REMOTE'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet nginx
install --directory --mode 0755 /etc/systemd/system/homekhelperd.service.d
cat > /etc/systemd/system/homekhelperd.service.d/nodes-multivm-e2e.conf <<'EOF'
[Service]
Environment=HOMEKHELPER_NODES_ENABLED=true
Environment=HOMEKHELPER_NODES_TRANSPORT_CA_CERTIFICATE=/etc/homekhelper-nodes-ca.pem
Environment=HOMEKHELPER_EXTERNAL_TLS=true
EOF
if [[ $POWER_MOCK == 1 ]]; then
cat >> /etc/systemd/system/homekhelperd.service.d/nodes-multivm-e2e.conf <<'EOF'
Environment=HOMEKHELPER_PRIVILEGED_SOCKET=/run/homekhelper/nodes-e2e-power.sock
Environment=HOMEKHELPER_POWER_RUNTIME=true
EOF
cat > /etc/systemd/system/homekhelper-nodes-e2e-power-mock.service <<'EOF'
[Unit]
Description=Non-destructive power provider fixture for disposable HomeKhelper Nodes VM test
After=local-fs.target homekhelper-privileged.service
Before=homekhelperd.service

[Service]
Type=simple
User=root
Group=homekhelper
UMask=0007
RuntimeDirectory=homekhelper
RuntimeDirectoryMode=0750
ExecStart=/usr/bin/python3 /usr/local/libexec/homekhelper-nodes-e2e-power-mock.py
Restart=on-failure
RestartSec=1s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/homekhelper
RestrictAddressFamilies=AF_UNIX
SystemCallFilter=~@reboot

[Install]
WantedBy=multi-user.target
EOF
fi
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
if [[ $POWER_MOCK == 1 ]]; then
    systemctl enable --now homekhelper-nodes-e2e-power-mock.service
    for attempt in 1 2 3 4 5; do
        [[ -S /run/homekhelper/nodes-e2e-power.sock ]] && break
        [[ $attempt != 5 ]] || { echo 'mock power socket did not become ready' >&2; exit 1; }
        sleep 1
    done
fi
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
response=$(mktemp)
trap 'rm -f -- "$jar" "$response"' EXIT
login=$(curl --fail --silent --show-error --cookie-jar "$jar" --header 'content-type: application/json' \
  --data "$(python3 - "$PASSWORD" <<'PY'
import json, sys
print(json.dumps({'username': 'nodes-admin', 'password': sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
if ! status=$(printf '%s' "$PAYLOAD_B64" | base64 -d | curl --silent --show-error \
  --output "$response" --write-out '%{http_code}' --cookie "$jar" \
  --header "x-csrf-token: $csrf" --header 'content-type: application/json' --data-binary @- \
  "http://127.0.0.1:9080/api/v1/plugins/nodes.core/operations/$OPERATION"); then
  printf 'Nodes operation %s transport failed; response body: ' "$OPERATION" >&2
  cat "$response" >&2
  exit 1
fi
if [[ ! $status =~ ^2[0-9][0-9]$ ]]; then
  printf 'Nodes operation %s returned HTTP %s; response body: ' "$OPERATION" "$status" >&2
  cat "$response" >&2
  exit 1
fi
cat "$response"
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

create_power_test_user() {
    local vm_root=$1 ssh_port=$2 admin_token=$3 username=$4 password=$5
    ssh_vm "$vm_root" "$ssh_port" "TOKEN=$(printf '%q' "$admin_token") USERNAME=$(printf '%q' "$username") PASSWORD=$(printf '%q' "$password") bash -s" <<'REMOTE'
set -euo pipefail
response=$(mktemp)
trap 'rm -f -- "$response"' EXIT
status=$(curl --silent --show-error --output "$response" --write-out '%{http_code}' \
  --header "Authorization: Bearer $TOKEN" \
  --header 'content-type: application/json' \
  --data "$(python3 - "$USERNAME" "$PASSWORD" <<'PY'
import json, sys
print(json.dumps({'username': sys.argv[1], 'display_name': sys.argv[1], 'password': sys.argv[2], 'administrator': False}))
PY
 )" http://127.0.0.1:9080/api/v1/users)
if [[ ! $status =~ ^2[0-9][0-9]$ ]]; then
    printf 'creating the test user returned HTTP %s; response body: ' "$status" >&2
    cat "$response" >&2
    exit 1
fi
python3 - "$response" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding='utf-8'))['id'], end='')
PY
REMOTE
}

token_for_user_vm() {
    local vm_root=$1 ssh_port=$2 username=$3 password=$4
    ssh_vm "$vm_root" "$ssh_port" "USERNAME=$(printf '%q' "$username") PASSWORD=$(printf '%q' "$password") bash -s" <<'REMOTE'
set -euo pipefail
jar=$(mktemp)
trap 'rm -f -- "$jar"' EXIT
login=$(curl --fail --silent --show-error --cookie-jar "$jar" --header 'content-type: application/json' \
  --data "$(python3 - "$USERNAME" "$PASSWORD" <<'PY'
import json, sys
print(json.dumps({'username': sys.argv[1], 'password': sys.argv[2]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
curl --fail --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" \
  --request POST http://127.0.0.1:9080/api/v1/auth/tokens | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"], end="")'
REMOTE
}

allow_power_acl_vm() {
    local vm_root=$1 ssh_port=$2 admin_token=$3 rule_id=$4 username=$5 resource=$6
    ssh_vm "$vm_root" "$ssh_port" "TOKEN=$(printf '%q' "$admin_token") RULE_ID=$(printf '%q' "$rule_id") USERNAME=$(printf '%q' "$username") RESOURCE=$(printf '%q' "$resource") bash -s" <<'REMOTE'
set -euo pipefail
curl --fail --silent --show-error --header "Authorization: Bearer $TOKEN" \
  --header 'content-type: application/json' \
  --data "$(python3 - "$RULE_ID" "$USERNAME" "$RESOURCE" <<'PY'
import json, sys
print(json.dumps({
    'id': sys.argv[1], 'priority': 100,
    'subject': {'user': sys.argv[2]}, 'resource': sys.argv[3],
    'action': 'power.reboot', 'effect': 'allow',
}))
PY
)" http://127.0.0.1:9080/api/v1/policy/rules >/dev/null
REMOTE
}

remove_acl_rule_vm() {
    local vm_root=$1 ssh_port=$2 admin_token=$3 rule_id=$4
    ssh_vm "$vm_root" "$ssh_port" "TOKEN=$(printf '%q' "$admin_token") RULE_ID=$(printf '%q' "$rule_id") bash -s" <<'REMOTE'
set -euo pipefail
curl --fail --silent --show-error --header "Authorization: Bearer $TOKEN" \
  --request DELETE "http://127.0.0.1:9080/api/v1/policy/rules/$RULE_ID" >/dev/null
REMOTE
}

remote_reboot_vm() {
    local vm_root=$1 ssh_port=$2 token=$3 request_id=$4
    ssh_vm "$vm_root" "$ssh_port" "TOKEN=$(printf '%q' "$token") REQUEST_ID=$(printf '%q' "$request_id") bash -s" <<'REMOTE'
set -euo pipefail
curl --fail --silent --show-error --header "Authorization: Bearer $TOKEN" \
  --header 'content-type: application/json' \
  --data "$(python3 - "$REQUEST_ID" <<'PY'
import json, sys
print(json.dumps({
    'node_id': 'node-b', 'request_id': sys.argv[1],
    'confirmation': 'REBOOT NODE node-b',
}))
PY
)" http://127.0.0.1:9080/api/v1/plugins/nodes.core/operations/remote_reboot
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
restrict_guest_egress "$vm_a_root" "$vm_a_port"
restrict_guest_egress "$vm_b_root" "$vm_b_port"
ensure_debian_apt_https "$vm_a_root" "$vm_a_port"
ensure_debian_apt_https "$vm_b_root" "$vm_b_port"
install_vm "$vm_a_root" "$vm_a_port"
install_vm "$vm_b_root" "$vm_b_port"
generate_certificates
configure_vm "$vm_a_root" "$vm_a_port" a 192.168.250.1
configure_vm "$vm_b_root" "$vm_b_port" b 192.168.250.2 1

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

# The target VM's system.core power controller points at a dedicated in-guest fixture socket.
# The fixture accepts only typed reboot/poweroff requests, logs them, and never invokes OS power.
readonly power_operator_password=$(openssl rand -base64 24 | tr -d '\n')
source_power_user_id=$(create_power_test_user "$vm_a_root" "$vm_a_port" "$token_a" \
    nodes-power-operator "$power_operator_password")
target_power_user_id=$(create_power_test_user "$vm_b_root" "$vm_b_port" "$token_b" \
    nodes-power-operator "$power_operator_password")
[[ -n $source_power_user_id && -n $target_power_user_id ]] || {
    echo 'could not create the local non-admin power test accounts' >&2
    exit 1
}
source_power_token=$(token_for_user_vm "$vm_a_root" "$vm_a_port" nodes-power-operator \
    "$power_operator_password")
[[ -n $source_power_token ]] || {
    echo 'could not mint local power test credentials' >&2
    exit 1
}
post_vm "$vm_b_root" "$vm_b_port" map_remote_user \
    "$(python3 - "$source_power_user_id" "$target_power_user_id" <<'PY'
import json, sys
print(json.dumps({
    'issuer_node_id': 'node-a',
    'source_subject_id': sys.argv[1],
    'target_user_id': sys.argv[2],
}))
PY
)" >/dev/null
allow_power_acl_vm "$vm_a_root" "$vm_a_port" "$token_a" nodes-e2e-source-node-power \
    nodes-power-operator node:node-b
allow_power_acl_vm "$vm_b_root" "$vm_b_port" "$token_b" nodes-e2e-target-node-power \
    nodes-power-operator node:node-b
allow_power_acl_vm "$vm_b_root" "$vm_b_port" "$token_b" nodes-e2e-target-host-power \
    nodes-power-operator host:power

power_request_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
remote_power_result=$(remote_reboot_vm "$vm_a_root" "$vm_a_port" "$source_power_token" \
    "$power_request_id")
printf '%s' "$remote_power_result" | grep --quiet '"scheduled":"reboot"'
if remote_reboot_vm "$vm_a_root" "$vm_a_port" "$source_power_token" "$power_request_id" >/dev/null 2>&1; then
    echo 'remote power handoff replay was unexpectedly accepted' >&2
    exit 1
fi

denied_request_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
remove_acl_rule_vm "$vm_b_root" "$vm_b_port" "$token_b" nodes-e2e-target-node-power
if remote_reboot_vm "$vm_a_root" "$vm_a_port" "$source_power_token" "$denied_request_id" >/dev/null 2>&1; then
    echo 'target node ACL denial was unexpectedly bypassed' >&2
    exit 1
fi
allow_power_acl_vm "$vm_b_root" "$vm_b_port" "$token_b" nodes-e2e-target-node-power \
    nodes-power-operator node:node-b
remove_acl_rule_vm "$vm_b_root" "$vm_b_port" "$token_b" nodes-e2e-target-host-power
denied_request_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
if remote_reboot_vm "$vm_a_root" "$vm_a_port" "$source_power_token" "$denied_request_id" >/dev/null 2>&1; then
    echo 'target host power ACL denial was unexpectedly bypassed' >&2
    exit 1
fi
allow_power_acl_vm "$vm_b_root" "$vm_b_port" "$token_b" nodes-e2e-target-host-power \
    nodes-power-operator host:power
remove_acl_rule_vm "$vm_a_root" "$vm_a_port" "$token_a" nodes-e2e-source-node-power
denied_request_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
if remote_reboot_vm "$vm_a_root" "$vm_a_port" "$source_power_token" "$denied_request_id" >/dev/null 2>&1; then
    echo 'source node ACL denial was unexpectedly bypassed' >&2
    exit 1
fi
mock_power_log=$(ssh_vm "$vm_b_root" "$vm_b_port" \
    'cat /var/lib/homekhelper/nodes-e2e-power-mock.jsonl')
printf '%s\n' "$mock_power_log" | python3 -c '
import json, sys
rows = [json.loads(line) for line in sys.stdin if line.strip()]
assert len(rows) == 1, f"expected exactly one mock power invocation, got {len(rows)}"
assert rows[0] == {
    "action": "reboot",
    "confirmation": "REBOOT THIS HOST",
    "provider": "nodes-e2e-mock",
}
'
ssh_vm "$vm_b_root" "$vm_b_port" \
    'curl --fail --silent --show-error http://127.0.0.1:9080/api/v1/health >/dev/null'

# This uses the actual HTTPS NodeTransport (rather than serializing an enrollment locally) and
# proves bearer credentials, custom CA trust and receiving API authorization work together.
post_vm "$vm_a_root" "$vm_a_port" send_enrollment '{"node_id":"node-b"}' | grep --quiet 'node-a'

# Promote A to the primary and B to a secondary, then deliver a signed policy snapshot over the
# same transport. The event-driven sync may already have reserved an earlier sequence, so ask the
# plugin to allocate the next durable sequence instead of guessing one in this integration test.
post_vm "$vm_a_root" "$vm_a_port" configure '{"mode":"master_slave","local_node_id":"node-a","master_node_id":"node-a"}' >/dev/null
post_vm "$vm_b_root" "$vm_b_port" configure '{"mode":"master_slave","local_node_id":"node-b","master_node_id":"node-a"}' >/dev/null
post_vm "$vm_a_root" "$vm_a_port" sync_policy_to_secondaries '{}' | grep --quiet '"complete":true'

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

printf '%s\n' 'Nodes two-VM HTTPS enrollment, policy sync, endpoint failover, and mock-backed remote power handoff test passed.'
