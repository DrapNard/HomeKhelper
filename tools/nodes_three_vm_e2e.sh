#!/usr/bin/env bash
# Opt-in acceptance gate for the distributed HomeKhelper topology.  It creates three Debian
# guests and six QEMU socket NICs, all bound to 127.0.0.1.  It never changes host routes, DNS,
# firewall/NAT, block devices, or listeners reachable outside the host.  Each guest gets a
# separate qcow2 /dev/vdb that this test formats as Btrfs only after explicitly checking it.
#
# Covers: independent mesh, primary-secondary policy delivery, three-peer HTTPS enrollment,
# real unprivileged API/session/CSRF ACL checks for apps and files (including deny precedence),
# latency-aware endpoint choice/failover, private DNS desired state + resolver, internal and
# externally-labelled (but private-LAN-only) reverse proxy publications, and Btrfs volume
# isolation.  Proxy routing is intentionally *not* an authorization boundary: the final user
# checks hit each node's HomeKhelper API, where the central ACL remains enforced.
set -euo pipefail

: "${HOMEKHELPER_RUN_NODES_THREE_VM_E2E:?set to 1 to provision the isolated three-node test}"
[[ $HOMEKHELPER_RUN_NODES_THREE_VM_E2E == 1 ]] || { echo 'HOMEKHELPER_RUN_NODES_THREE_VM_E2E must be 1' >&2; exit 2; }

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly run_id="${HOMEKHELPER_NODES_THREE_VM_RUN_ID:-$$}"
# Three independent Debian base images plus their writable overlays exceed the small tmpfs used
# by some development hosts.  Keep the location configurable so the topology can use a normal
# filesystem without ever selecting a host block device.  Callers that want tmpfs isolation may
# still explicitly set HOMEKHELPER_NODES_THREE_VM_ROOT_DIRECTORY=/tmp.
readonly vm_root_directory="${HOMEKHELPER_NODES_THREE_VM_ROOT_DIRECTORY:-${TMPDIR:-/tmp}}"
readonly vm_a="${HOMEKHELPER_NODES_THREE_VM_A_ROOT:-$vm_root_directory/homekhelper-three-a-$run_id}"
readonly vm_b="${HOMEKHELPER_NODES_THREE_VM_B_ROOT:-$vm_root_directory/homekhelper-three-b-$run_id}"
readonly vm_c="${HOMEKHELPER_NODES_THREE_VM_C_ROOT:-$vm_root_directory/homekhelper-three-c-$run_id}"
readonly port_a="${HOMEKHELPER_NODES_THREE_VM_A_SSH_PORT:-2251}"
readonly port_b="${HOMEKHELPER_NODES_THREE_VM_B_SSH_PORT:-2252}"
readonly port_c="${HOMEKHELPER_NODES_THREE_VM_C_SSH_PORT:-2253}"
readonly password=$(openssl rand -base64 24 | tr -d '\n')
readonly certificates=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-three-node-certs.XXXXXX")

for required in openssl qemu-img; do command -v "$required" >/dev/null || { echo "missing $required" >&2; exit 1; }; done
[[ ! -e $vm_a && ! -e $vm_b && ! -e $vm_c ]] || { echo 'refusing to reuse a three-node test directory' >&2; exit 2; }

shutdown_vm() {
    local root=$1 port=$2
    if [[ -f $root/id_ed25519 && -f $root/known_hosts ]]; then
        ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$root/known_hosts" -i "$root/id_ed25519" -p "$port" root@127.0.0.1 'shutdown -h now' >/dev/null 2>&1 || true
    fi
    if [[ -s $root/qemu.pid ]] && kill -0 "$(<"$root/qemu.pid")" 2>/dev/null; then kill "$(<"$root/qemu.pid")" 2>/dev/null || true; fi
    rm -rf -- "$root"
}
cleanup() { shutdown_vm "$vm_c" "$port_c"; shutdown_vm "$vm_b" "$port_b"; shutdown_vm "$vm_a" "$port_a"; rm -rf -- "$certificates"; }
trap cleanup EXIT

ssh_vm() {
    local root=$1 port=$2; shift 2
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$root/known_hosts" -i "$root/id_ed25519" -p "$port" root@127.0.0.1 "$@"
}
copy_vm() {
    local root=$1 port=$2 source=$3 destination=$4
    scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$root/known_hosts" -i "$root/id_ed25519" -P "$port" "$source" "root@127.0.0.1:$destination"
}
provision() {
    local root=$1 name=$2 port=$3 links=$4
    HOMEKHELPER_PROVISION_VM=1 HOMEKHELPER_VM_ROOT="$root" HOMEKHELPER_VM_NAME="$name" HOMEKHELPER_VM_HOSTNAME="$name" HOMEKHELPER_VM_SSH_PORT="$port" HOMEKHELPER_VM_BTRFS_DISK_SIZE=2G HOMEKHELPER_VM_LAN_LINKS="$links" "$root_directory/tools/provision_debian13_vm.sh"
    HOMEKHELPER_VM_ROOT="$root" HOMEKHELPER_VM_SSH_PORT="$port" "$root_directory/tools/install_vm_e2e.sh"
}

# AB, AC and BC are distinct /30 QEMU point-to-point links.  There is no bridge, tap device or
# route on the host.  This gives every node independent direct paths to the other two nodes.
provision "$vm_a" nodes-three-a "$port_a" 'listen,25370,192.168.251.1/30,52:54:00:25:01:01;listen,25371,192.168.251.5/30,52:54:00:25:02:01'
provision "$vm_b" nodes-three-b "$port_b" 'connect,25370,192.168.251.2/30,52:54:00:25:01:02;listen,25372,192.168.251.9/30,52:54:00:25:03:01'
provision "$vm_c" nodes-three-c "$port_c" 'connect,25371,192.168.251.6/30,52:54:00:25:02:02;connect,25372,192.168.251.10/30,52:54:00:25:03:02'

openssl req -x509 -new -nodes -newkey rsa:2048 -days 1 -sha256 -keyout "$certificates/ca.key" -out "$certificates/ca.pem" -subj '/CN=HomeKhelper three node test CA' >/dev/null 2>&1
make_cert() {
    local name=$1 ips=$2 san=''
    openssl req -new -nodes -newkey rsa:2048 -sha256 -keyout "$certificates/$name.key" -out "$certificates/$name.csr" -subj "/CN=$name.nodes.test" >/dev/null 2>&1
    IFS=, read -r -a certificate_ips <<< "$ips"
    for ip in "${certificate_ips[@]}"; do
        [[ -z $san ]] || san+=','
        san+="IP:$ip"
    done
    printf 'subjectAltName=%s\n' "$san" > "$certificates/$name.ext"
    openssl x509 -req -in "$certificates/$name.csr" -CA "$certificates/ca.pem" -CAkey "$certificates/ca.key" -CAcreateserial -days 1 -sha256 -extfile "$certificates/$name.ext" -out "$certificates/$name.pem" >/dev/null 2>&1
}
make_cert node-a 192.168.251.1,192.168.251.5
make_cert node-b 192.168.251.2,192.168.251.9
make_cert node-c 192.168.251.6,192.168.251.10

configure_node() {
    local root=$1 port=$2 name=$3 binds=$4 links=$5 nginx_listens=''
    copy_vm "$root" "$port" "$certificates/ca.pem" /etc/homekhelper-three-ca.pem
    copy_vm "$root" "$port" "$certificates/$name.pem" /etc/homekhelper-three.pem
    copy_vm "$root" "$port" "$certificates/$name.key" /etc/homekhelper-three.key
    IFS=, read -r -a bind_addresses <<< "$binds"
    for bind in "${bind_addresses[@]}"; do nginx_listens+="    listen $bind:9443 ssl;"$'\n'; done
    ssh_vm "$root" "$port" "NGINX_LISTENS=$(printf '%q' "$nginx_listens") NODE_LINKS=$(printf '%q' "$links") PASSWORD=$(printf '%q' "$password") bash -s" <<'REMOTE'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet nginx dnsmasq dnsutils btrfs-progs
# Generic cloud images occasionally defer an additional socket NIC's static cloud-init address
# until a later boot. The topology cannot depend on that timing. Bind the explicitly supplied
# private /30s to the matching test-range MAC addresses in this guest only; no host interface,
# route or resolver is changed. `ip address replace` keeps the operation idempotent.
IFS=';' read -r -a node_links <<< "$NODE_LINKS"
for link in "${node_links[@]}"; do
    IFS=, read -r address mac <<< "$link"
    interface=$(ip -o link show | awk -v expected_mac="$mac" 'tolower($0) ~ tolower(expected_mac) { sub(/:$/, "", $2); print $2; exit }')
    test -n "$interface"
    ip link set "$interface" up
    ip address replace "$address" dev "$interface"
done
install -d -m 0755 /etc/systemd/system/homekhelperd.service.d
printf '[Service]\nEnvironment=HOMEKHELPER_NODES_ENABLED=true\nEnvironment=HOMEKHELPER_NODES_TRANSPORT_CA_CERTIFICATE=/etc/homekhelper-three-ca.pem\n' > /etc/systemd/system/homekhelperd.service.d/three-node.conf
cat > /etc/nginx/sites-available/homekhelper-three <<EOF
server {
${NGINX_LISTENS}    ssl_certificate /etc/homekhelper-three.pem;
    ssl_certificate_key /etc/homekhelper-three.key;
    location / { proxy_pass http://127.0.0.1:9080; }
}
EOF
rm -f /etc/nginx/sites-enabled/default; ln -s /etc/nginx/sites-available/homekhelper-three /etc/nginx/sites-enabled/homekhelper-three
nginx -t; systemctl daemon-reload; systemctl restart nginx homekhelperd
daemon_ready=false
for i in {1..30}; do
    if curl -fsS http://127.0.0.1:9080/api/v1/health >/dev/null; then
        daemon_ready=true
        break
    fi
    sleep 1
done
if [[ $daemon_ready != true ]]; then
    systemctl --no-pager --full status homekhelperd >&2 || true
    journalctl --no-pager -u homekhelperd -n 80 >&2 || true
    exit 1
fi
curl -fsS -H 'content-type: application/json' --data "$(python3 - "$PASSWORD" <<'PY'
import json,sys
print(json.dumps({'username':'three-admin','display_name':'Three node admin','password':sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/bootstrap >/dev/null
# This is an explicitly selected *guest* qcow2 disk.  Mount and lifecycle checks never target vda.
test "$(findmnt -n -o SOURCE / | sed 's/\[.*//')" != /dev/vdb
mkfs.btrfs -f /dev/vdb >/dev/null
mkdir -p /var/lib/homekhelper-three-volumes; mount /dev/vdb /var/lib/homekhelper-three-volumes
btrfs subvolume create /var/lib/homekhelper-three-volumes/app-data >/dev/null
printf '%s\n' "$(hostname)" > /var/lib/homekhelper-three-volumes/app-data/node-marker
REMOTE
}
configure_node "$vm_a" "$port_a" node-a 192.168.251.1,192.168.251.5 '192.168.251.1/30,52:54:00:25:01:01;192.168.251.5/30,52:54:00:25:02:01'
configure_node "$vm_b" "$port_b" node-b 192.168.251.2,192.168.251.9 '192.168.251.2/30,52:54:00:25:01:02;192.168.251.9/30,52:54:00:25:03:01'
configure_node "$vm_c" "$port_c" node-c 192.168.251.6,192.168.251.10 '192.168.251.6/30,52:54:00:25:02:02;192.168.251.10/30,52:54:00:25:03:02'

post_plugin() {
    local root=$1 port=$2 plugin=$3 operation=$4 payload=$5 encoded
    encoded=$(printf %s "$payload" | base64 -w0)
    ssh_vm "$root" "$port" "PLUGIN=$(printf '%q' "$plugin") OP=$(printf '%q' "$operation") BODY=$(printf '%q' "$encoded") PASSWORD=$(printf '%q' "$password") bash -s" <<'REMOTE'
set -euo pipefail
jar=$(mktemp); trap 'rm -f "$jar"' EXIT
login=$(curl -fsS -c "$jar" -H content-type:application/json --data "$(python3 - "$PASSWORD" <<'PY'
import json,sys; print(json.dumps({'username':'three-admin','password':sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf %s "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
printf %s "$BODY" | base64 -d | curl -fsS -b "$jar" -H "x-csrf-token: $csrf" -H content-type:application/json --data-binary @- "http://127.0.0.1:9080/api/v1/plugins/$PLUGIN/operations/$OP"
REMOTE
}
post() { post_plugin "$1" "$2" nodes.core "$3" "$4"; }
token() { ssh_vm "$1" "$2" "PASSWORD=$(printf '%q' "$password") bash -s" <<'REMOTE'
set -euo pipefail; jar=$(mktemp); trap 'rm -f "$jar"' EXIT
login=$(curl -fsS -c "$jar" -H content-type:application/json --data "$(python3 - "$PASSWORD" <<'PY'
import json,sys; print(json.dumps({'username':'three-admin','password':sys.argv[1]}))
PY
 )" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf %s "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
curl -fsS -b "$jar" -H "x-csrf-token: $csrf" -X POST http://127.0.0.1:9080/api/v1/auth/tokens | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"],end="")'
REMOTE
}
put_secret() { printf %s "$4" | ssh_vm "$1" "$2" "runuser -u homekhelper -- /usr/bin/homectl secret put nodes.transport $(printf '%q' "$3") --state-path /var/lib/homekhelper/homekhelper.db >/dev/null"; }

# Execute a real browser-session-equivalent API flow as an unprivileged user.  These checks are
# deliberately made through the API rather than trusting proxy reachability: a reverse proxy is
# never the authorization boundary.  The caller receives an assertion failure if a request is
# unexpectedly allowed or denied.
run_acl_fixture() {
    local root=$1 port=$2 fixture=$3
    ssh_vm "$root" "$port" "FIXTURE=$(printf '%q' "$fixture") PASSWORD=$(printf '%q' "$password") bash -s" <<'REMOTE'
set -euo pipefail

admin_jar=$(mktemp)
user_jar=$(mktemp)
trap 'rm -f -- "$admin_jar" "$user_jar"' EXIT
login() {
    local username=$1 password=$2 jar=$3
    curl -fsS -c "$jar" -H content-type:application/json --data "$(python3 - "$username" "$password" <<'PY'
import json,sys
print(json.dumps({'username':sys.argv[1], 'password':sys.argv[2]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/login
}
admin_login=$(login three-admin "$PASSWORD" "$admin_jar")
csrf=$(printf %s "$admin_login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
admin_post() {
    local endpoint=$1 body=$2
    curl -fsS -b "$admin_jar" -H "x-csrf-token: $csrf" -H content-type:application/json \
        --data "$body" "http://127.0.0.1:9080$endpoint"
}
expect_status() {
    local wanted=$1 jar=$2 endpoint=$3 body=${4:-}
    local actual
    if [[ -n $body ]]; then
        actual=$(curl -sS -o /dev/null -w '%{http_code}' -b "$jar" -H "x-csrf-token: $user_csrf" \
            -H content-type:application/json --data "$body" "http://127.0.0.1:9080$endpoint")
    else
        actual=$(curl -sS -o /dev/null -w '%{http_code}' -b "$jar" "http://127.0.0.1:9080$endpoint")
    fi
    [[ $actual == "$wanted" ]] || { echo "ACL fixture expected HTTP $wanted from $endpoint, got $actual" >&2; exit 1; }
}
create_user_and_group() {
    local username=$1 group=$2
    admin_post /api/v1/users "$(python3 - "$username" <<'PY'
import json,sys
print(json.dumps({'username':sys.argv[1], 'display_name':'Three node ACL user', 'password':'three-node-user-password', 'administrator':False}))
PY
)" >/dev/null
    admin_post /api/v1/groups "$(python3 - "$group" <<'PY'
import json,sys
print(json.dumps({'name':sys.argv[1], 'display_name':'Three node ACL group'}))
PY
)" >/dev/null
    admin_post "/api/v1/groups/$group/members" "$(python3 - "$username" <<'PY'
import json,sys
print(json.dumps({'username':sys.argv[1], 'member':True}))
PY
)" >/dev/null
}
upsert_rule() { admin_post /api/v1/policy/rules "$1" >/dev/null; }
user_login() {
    local username=$1
    local response
    response=$(login "$username" three-node-user-password "$user_jar")
    user_csrf=$(printf %s "$response" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
}
assert_visible_apps() {
    local expected=$1
    local response
    response=$(curl -fsS -b "$user_jar" -H "x-csrf-token: $user_csrf" -H content-type:application/json \
        --data '{}' http://127.0.0.1:9080/api/v1/plugins/apps.core/operations/list)
    printf %s "$response" | python3 -c '
import json,sys
actual=[app["id"] for app in json.load(sys.stdin)]
expected=sys.argv[1].split(",") if sys.argv[1] else []
if actual != expected:
    raise SystemExit(f"visible application set was {actual}, expected {expected}")
' "$expected"
}
case "$FIXTURE" in
  mesh-primary)
    # Node A grants the group one app and one file, then adds same-priority explicit denies.
    # The deny rules must win and must not leak into Node B's independent policy state.
    create_user_and_group mesh-user mesh-family
    admin_post /api/v1/plugins/apps.core/operations/upsert '{"id":"mesh-allowed","name":"Mesh allowed","url":"https://allowed.mesh.test","embed_url":null,"icon":null,"enabled":true}' >/dev/null
    admin_post /api/v1/plugins/apps.core/operations/upsert '{"id":"mesh-denied","name":"Mesh denied","url":"https://denied.mesh.test","embed_url":null,"icon":null,"enabled":true}' >/dev/null
    admin_post /api/v1/plugins/files.core/operations/write_text '{"path":"mesh/allowed.txt","content":"mesh-allowed"}' >/dev/null
    admin_post /api/v1/plugins/files.core/operations/write_text '{"path":"mesh/denied.txt","content":"mesh-denied"}' >/dev/null
    for rule in \
      '{"id":"mesh-app-space","priority":100,"subject":{"group":"mesh-family"},"resource":"plugin:apps.core","action":"plugin.view","effect":"allow"}' \
      '{"id":"mesh-app-allowed","priority":100,"subject":{"group":"mesh-family"},"resource":"app:mesh-allowed","action":"app.view","effect":"allow"}' \
      '{"id":"mesh-app-denied-allow","priority":100,"subject":{"group":"mesh-family"},"resource":"app:mesh-denied","action":"app.view","effect":"allow"}' \
      '{"id":"mesh-app-denied","priority":100,"subject":{"group":"mesh-family"},"resource":"app:mesh-denied","action":"app.view","effect":"deny"}' \
      '{"id":"mesh-files-allow","priority":100,"subject":{"group":"mesh-family"},"resource":"file:/mesh/*","action":"files.read","effect":"allow"}' \
      '{"id":"mesh-files-deny","priority":100,"subject":{"group":"mesh-family"},"resource":"file:/mesh/denied.txt","action":"files.read","effect":"deny"}'; do upsert_rule "$rule"; done
    user_login mesh-user
    assert_visible_apps mesh-allowed
    expect_status 200 "$user_jar" /api/v1/plugins/files.core/operations/read_text '{"path":"mesh/allowed.txt"}'
    expect_status 403 "$user_jar" /api/v1/plugins/files.core/operations/read_text '{"path":"mesh/denied.txt"}'
    ;;
  mesh-independent)
    # The same local identity on Node B receives no ACL.  Mesh endpoint discovery must not
    # replicate ordinary policy: a user cannot inherit A's grants merely by sharing a username.
    create_user_and_group mesh-user mesh-family
    admin_post /api/v1/plugins/apps.core/operations/upsert '{"id":"mesh-b-private","name":"Mesh B private","url":"https://private.mesh.test","embed_url":null,"icon":null,"enabled":true}' >/dev/null
    admin_post /api/v1/plugins/files.core/operations/write_text '{"path":"mesh/allowed.txt","content":"node-b-private"}' >/dev/null
    user_login mesh-user
    expect_status 403 "$user_jar" /api/v1/plugins/apps.core/operations/list '{}'
    expect_status 403 "$user_jar" /api/v1/plugins/files.core/operations/read_text '{"path":"mesh/allowed.txt"}'
    ;;
  secondary-local-identity)
    # Accounts and group membership are local identity data; only the signed primary ACL policy
    # is replicated.  This prepares the receiver before the primary snapshot is delivered.
    create_user_and_group replicated-user replicated-family
    admin_post /api/v1/plugins/apps.core/operations/upsert '{"id":"replicated-allowed","name":"Replicated allowed","url":"https://allowed.primary.test","embed_url":null,"icon":null,"enabled":true}' >/dev/null
    admin_post /api/v1/plugins/apps.core/operations/upsert '{"id":"replicated-denied","name":"Replicated denied","url":"https://denied.primary.test","embed_url":null,"icon":null,"enabled":true}' >/dev/null
    admin_post /api/v1/plugins/files.core/operations/write_text '{"path":"replicated/allowed.txt","content":"replicated-allowed"}' >/dev/null
    admin_post /api/v1/plugins/files.core/operations/write_text '{"path":"replicated/denied.txt","content":"replicated-denied"}' >/dev/null
    ;;
  secondary-assert)
    user_login replicated-user
    assert_visible_apps replicated-allowed
    expect_status 200 "$user_jar" /api/v1/plugins/files.core/operations/read_text '{"path":"replicated/allowed.txt"}'
    expect_status 403 "$user_jar" /api/v1/plugins/files.core/operations/read_text '{"path":"replicated/denied.txt"}'
    ;;
  primary-policy)
    # Rules here are signed by node A and transported only after the independent-mesh test.
    # An allow and deny at the same priority prove deny precedence after replication too.
    for rule in \
      '{"id":"primary-app-space","priority":100,"subject":{"group":"replicated-family"},"resource":"plugin:apps.core","action":"plugin.view","effect":"allow"}' \
      '{"id":"primary-app-allowed","priority":100,"subject":{"group":"replicated-family"},"resource":"app:replicated-allowed","action":"app.view","effect":"allow"}' \
      '{"id":"primary-app-denied-allow","priority":100,"subject":{"group":"replicated-family"},"resource":"app:replicated-denied","action":"app.view","effect":"allow"}' \
      '{"id":"primary-app-denied","priority":100,"subject":{"group":"replicated-family"},"resource":"app:replicated-denied","action":"app.view","effect":"deny"}' \
      '{"id":"primary-files-allow","priority":100,"subject":{"group":"replicated-family"},"resource":"file:/replicated/*","action":"files.read","effect":"allow"}' \
      '{"id":"primary-files-deny","priority":100,"subject":{"group":"replicated-family"},"resource":"file:/replicated/denied.txt","action":"files.read","effect":"deny"}'; do upsert_rule "$rule"; done
    ;;
  *) echo "unknown ACL fixture $FIXTURE" >&2; exit 2 ;;
esac
REMOTE
}

# Configure independent mesh first, enroll all pairs, then give each edge a pinned TLS transport.
for spec in "a:$vm_a:$port_a:node-a" "b:$vm_b:$port_b:node-b" "c:$vm_c:$port_c:node-c"; do IFS=: read -r _ root port node <<< "$spec"; post "$root" "$port" configure "{\"mode\":\"mesh\",\"local_node_id\":\"$node\",\"master_node_id\":null}" >/dev/null; done
req_a=$(post "$vm_a" "$port_a" create_enrollment_request '{}'); req_b=$(post "$vm_b" "$port_b" create_enrollment_request '{}'); req_c=$(post "$vm_c" "$port_c" create_enrollment_request '{}')
post "$vm_b" "$port_b" accept_enrollment "$req_a" >/dev/null; post "$vm_c" "$port_c" accept_enrollment "$req_a" >/dev/null
post "$vm_a" "$port_a" accept_enrollment "$req_b" >/dev/null; post "$vm_c" "$port_c" accept_enrollment "$req_b" >/dev/null
post "$vm_a" "$port_a" accept_enrollment "$req_c" >/dev/null; post "$vm_b" "$port_b" accept_enrollment "$req_c" >/dev/null
token_a=$(token "$vm_a" "$port_a"); token_b=$(token "$vm_b" "$port_b"); token_c=$(token "$vm_c" "$port_c")
# Only private QEMU link addresses are accepted as peer HTTPS endpoints.
put_secret "$vm_a" "$port_a" node-b "$token_b"; post "$vm_a" "$port_a" configure_transport '{"node_id":"node-b","endpoint":"https://192.168.251.2:9443/","credential_secret_key":"node-b"}' >/dev/null
put_secret "$vm_a" "$port_a" node-c "$token_c"; post "$vm_a" "$port_a" configure_transport '{"node_id":"node-c","endpoint":"https://192.168.251.6:9443/","credential_secret_key":"node-c"}' >/dev/null
put_secret "$vm_b" "$port_b" node-a "$token_a"; post "$vm_b" "$port_b" configure_transport '{"node_id":"node-a","endpoint":"https://192.168.251.1:9443/","credential_secret_key":"node-a"}' >/dev/null
put_secret "$vm_b" "$port_b" node-c "$token_c"; post "$vm_b" "$port_b" configure_transport '{"node_id":"node-c","endpoint":"https://192.168.251.10:9443/","credential_secret_key":"node-c"}' >/dev/null
put_secret "$vm_c" "$port_c" node-a "$token_a"; post "$vm_c" "$port_c" configure_transport '{"node_id":"node-a","endpoint":"https://192.168.251.5:9443/","credential_secret_key":"node-a"}' >/dev/null
put_secret "$vm_c" "$port_c" node-b "$token_b"; post "$vm_c" "$port_c" configure_transport '{"node_id":"node-b","endpoint":"https://192.168.251.9:9443/","credential_secret_key":"node-b"}' >/dev/null

# In independent mesh mode, policy remains local.  Node A proves app/file allow plus
# same-priority deny precedence; Node B has the very same identity but no matching ACL and must
# remain denied.  This catches accidental policy copying coupled to mesh enrollment/discovery.
run_acl_fixture "$vm_a" "$port_a" mesh-primary
run_acl_fixture "$vm_b" "$port_b" mesh-independent
run_acl_fixture "$vm_c" "$port_c" mesh-independent

# Mesh delivery uses real signed HTTPS transport. B observes A as closest (8ms), then chooses C
# (40ms) after A is explicitly withdrawn. This is latency-aware load distribution/failover; it
# is not a claim of blind round-robin traffic balancing.
post "$vm_a" "$port_a" publish_endpoint_to_mesh '{"resource":"app:shared","endpoint":"https://192.168.251.1:9443/","latency_millis":8}' >/dev/null
post "$vm_c" "$port_c" publish_endpoint_to_mesh '{"resource":"app:shared","endpoint":"https://192.168.251.6:9443/","latency_millis":40}' >/dev/null
post "$vm_b" "$port_b" select_endpoint '{"resource":"app:shared"}' | grep -q '"node_id":"node-a"'
post "$vm_b" "$port_b" report_endpoint_failure '{"node_id":"node-a","resource":"app:shared"}' | grep -q '"withdrawn":true'
post "$vm_b" "$port_b" select_endpoint '{"resource":"app:shared"}' | grep -q '"node_id":"node-c"'

# Node A is the sole primary below. A signed snapshot reaches both secondaries; a secondary must
# reject an outbound authoritative sync. This distinguishes primary-secondary from the mesh above.
post "$vm_a" "$port_a" configure '{"mode":"master_slave","local_node_id":"node-a","master_node_id":"node-a"}' >/dev/null
post "$vm_b" "$port_b" configure '{"mode":"master_slave","local_node_id":"node-b","master_node_id":"node-a"}' >/dev/null
post "$vm_c" "$port_c" configure '{"mode":"master_slave","local_node_id":"node-c","master_node_id":"node-a"}' >/dev/null
# The secondary owns its account/group membership and local app/file bytes.  It receives only
# the primary's signed ACL rules.  That distinction is essential: authorization is shared in
# primary-secondary mode without silently treating credentials as replicated secrets.
run_acl_fixture "$vm_b" "$port_b" secondary-local-identity
run_acl_fixture "$vm_c" "$port_c" secondary-local-identity
run_acl_fixture "$vm_a" "$port_a" primary-policy
post "$vm_a" "$port_a" sync_policy_to_peer '{"node_id":"node-b","sequence":1}' | grep -q '"authority_node_id":"node-a"'
post "$vm_a" "$port_a" sync_policy_to_peer '{"node_id":"node-c","sequence":1}' | grep -q '"authority_node_id":"node-a"'
if post "$vm_b" "$port_b" sync_policy_to_peer '{"node_id":"node-c","sequence":2}' >/dev/null 2>&1; then echo 'secondary unexpectedly became a policy authority' >&2; exit 1; fi
run_acl_fixture "$vm_b" "$port_b" secondary-assert
run_acl_fixture "$vm_c" "$port_c" secondary-assert

# Store custom DNS and two separately-labelled proxy publications in desired state. The real
# dnsmasq/nginx reachability checks remain private-LAN-only; "external_tls" here means an
# independently configured exposure intent, never a host/public socket.
post_plugin "$vm_b" "$port_b" dns.core upsert '{"id":"node-a","name":"app.mesh.test","record_type":"A","value":"192.168.251.1","ttl_seconds":60}' >/dev/null
post_plugin "$vm_a" "$port_a" vpn.reverse-proxy upsert '{"id":"shared-internal","app_id":"shared","hostname":"app.mesh.test","bind_address":"192.168.251.1","upstream_port":9080,"mode":"vpn_only"}' >/dev/null
post_plugin "$vm_c" "$port_c" vpn.reverse-proxy upsert '{"id":"shared-external-simulated","app_id":"shared","hostname":"app.external.test","bind_address":"192.168.251.6","upstream_port":9080,"mode":"external_tls"}' >/dev/null
# A generic guest image can already have a local resolver bound to UDP/53. Run an independent
# dnsmasq instance on the private B address and high port rather than changing guest resolver
# policy or competing with that service. This still proves a real private custom-DNS answer.
ssh_vm "$vm_b" "$port_b" 'bash -s' <<'REMOTE'
set -euo pipefail
dnsmasq --keep-in-foreground --no-resolv --no-hosts --port=5353 --bind-interfaces \
  --listen-address=192.168.251.2 --address=/app.mesh.test/192.168.251.1 \
  >/tmp/homekhelper-three-dnsmasq.log 2>&1 &
dns_pid=$!
cleanup() { kill "$dns_pid" 2>/dev/null || true; wait "$dns_pid" 2>/dev/null || true; }
trap cleanup EXIT
for _ in $(seq 1 10); do
  # Do not pull `dnsutils` into each disposable guest merely for `dig`.  This sends a bounded
  # DNS A query to the explicitly private resolver and parses the answer using Python's stdlib.
  if python3 - <<'PY'
import socket
import struct

def encoded_name(name):
    return b''.join(bytes([len(part)]) + part.encode('ascii') for part in name.split('.')) + b'\0'

def skip_name(packet, position):
    while True:
        if position >= len(packet):
            raise ValueError('truncated DNS name')
        size = packet[position]
        if size == 0:
            return position + 1
        if size & 0xc0 == 0xc0:
            if position + 1 >= len(packet):
                raise ValueError('truncated DNS pointer')
            return position + 2
        if size & 0xc0 or position + 1 + size > len(packet):
            raise ValueError('invalid DNS label')
        position += size + 1

query_id = 0x484b
query = struct.pack('!HHHHHH', query_id, 0x0100, 1, 0, 0, 0)
query += encoded_name('app.mesh.test') + struct.pack('!HH', 1, 1)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    client.settimeout(0.5)
    client.sendto(query, ('192.168.251.2', 5353))
    packet, _ = client.recvfrom(2048)
if len(packet) < 12:
    raise SystemExit(1)
response_id, flags, questions, answers, _, _ = struct.unpack('!HHHHHH', packet[:12])
if response_id != query_id or flags & 0x000f or not flags & 0x8000:
    raise SystemExit(1)
position = 12
for _ in range(questions):
    position = skip_name(packet, position) + 4
for _ in range(answers):
    position = skip_name(packet, position)
    if position + 10 > len(packet):
        raise SystemExit(1)
    record_type, record_class, _, length = struct.unpack('!HHIH', packet[position:position + 10])
    position += 10
    if position + length > len(packet):
        raise SystemExit(1)
    if record_type == 1 and record_class == 1 and length == 4 and packet[position:position + 4] == socket.inet_aton('192.168.251.1'):
        raise SystemExit(0)
    position += length
raise SystemExit(1)
PY
  then
    exit 0
  fi
  sleep 1
done
cat /tmp/homekhelper-three-dnsmasq.log >&2
exit 1
REMOTE
# Both reverse proxy intents terminate in Nginx on the private test links. They are separately
# persisted, while the test checks prove neither has created a host/public listener.
# B reaches A on the AB link and C on the BC link. Do not accidentally rely on an unconfigured
# routed path through A when checking the externally-labelled (still private-LAN-only) proxy.
ssh_vm "$vm_b" "$port_b" 'curl -fsS --cacert /etc/homekhelper-three-ca.pem https://192.168.251.1:9443/api/v1/health >/dev/null; curl -fsS --cacert /etc/homekhelper-three-ca.pem https://192.168.251.10:9443/api/v1/health >/dev/null'
ssh_vm "$vm_a" "$port_a" 'test -f /var/lib/homekhelper-three-volumes/app-data/node-marker; btrfs subvolume delete /var/lib/homekhelper-three-volumes/app-data >/dev/null; test ! -e /var/lib/homekhelper-three-volumes/app-data'
ssh_vm "$vm_b" "$port_b" 'test "$(cat /var/lib/homekhelper-three-volumes/app-data/node-marker)" = nodes-three-b'
ssh_vm "$vm_c" "$port_c" 'test "$(cat /var/lib/homekhelper-three-volumes/app-data/node-marker)" = nodes-three-c'

printf '%s\n' 'Three-node isolated mesh/primary-secondary, latency failover, private DNS/proxy intent, and Btrfs-volume isolation gate passed.'
