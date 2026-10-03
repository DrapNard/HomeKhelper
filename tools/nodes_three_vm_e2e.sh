#!/usr/bin/env bash
# Opt-in acceptance gate for the distributed HomeKhelper topology.  It creates three Debian
# guests and six QEMU socket NICs, all bound to 127.0.0.1.  It never changes host routes, DNS,
# firewall/NAT, block devices, or listeners reachable outside the host.  Each guest gets a
# separate qcow2 /dev/vdb that this test formats as Btrfs only after explicitly checking it.
#
# Covers: independent mesh, primary-secondary policy delivery, three-peer HTTPS enrollment,
# latency-aware endpoint choice/failover, private DNS desired state + resolver, internal and
# externally-labelled (but private-LAN-only) reverse proxy publications, and Btrfs volume
# isolation.  Proxy routing is intentionally *not* an authorization boundary: the final user
# checks hit each node's HomeKhelper API, where the central ACL remains enforced.
set -euo pipefail

: "${HOMEKHELPER_RUN_NODES_THREE_VM_E2E:?set to 1 to provision the isolated three-node test}"
[[ $HOMEKHELPER_RUN_NODES_THREE_VM_E2E == 1 ]] || { echo 'HOMEKHELPER_RUN_NODES_THREE_VM_E2E must be 1' >&2; exit 2; }

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly run_id="${HOMEKHELPER_NODES_THREE_VM_RUN_ID:-$$}"
readonly vm_a="${HOMEKHELPER_NODES_THREE_VM_A_ROOT:-/tmp/homekhelper-three-a-$run_id}"
readonly vm_b="${HOMEKHELPER_NODES_THREE_VM_B_ROOT:-/tmp/homekhelper-three-b-$run_id}"
readonly vm_c="${HOMEKHELPER_NODES_THREE_VM_C_ROOT:-/tmp/homekhelper-three-c-$run_id}"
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
    local root=$1 port=$2 name=$3 binds=$4 nginx_listens=''
    copy_vm "$root" "$port" "$certificates/ca.pem" /etc/homekhelper-three-ca.pem
    copy_vm "$root" "$port" "$certificates/$name.pem" /etc/homekhelper-three.pem
    copy_vm "$root" "$port" "$certificates/$name.key" /etc/homekhelper-three.key
    IFS=, read -r -a bind_addresses <<< "$binds"
    for bind in "${bind_addresses[@]}"; do nginx_listens+="    listen $bind:9443 ssl;"$'\n'; done
    ssh_vm "$root" "$port" "NGINX_LISTENS=$(printf '%q' "$nginx_listens") PASSWORD=$(printf '%q' "$password") bash -s" <<'REMOTE'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet nginx dnsmasq btrfs-progs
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
for i in {1..10}; do curl -fsS http://127.0.0.1:9080/api/v1/health >/dev/null && break; sleep 1; done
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
configure_node "$vm_a" "$port_a" node-a 192.168.251.1,192.168.251.5
configure_node "$vm_b" "$port_b" node-b 192.168.251.2,192.168.251.9
configure_node "$vm_c" "$port_c" node-c 192.168.251.6,192.168.251.10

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
post "$vm_a" "$port_a" sync_policy_to_peer '{"node_id":"node-b","sequence":1}' | grep -q '"authority_node_id":"node-a"'
post "$vm_a" "$port_a" sync_policy_to_peer '{"node_id":"node-c","sequence":1}' | grep -q '"authority_node_id":"node-a"'
if post "$vm_b" "$port_b" sync_policy_to_peer '{"node_id":"node-c","sequence":2}' >/dev/null 2>&1; then echo 'secondary unexpectedly became a policy authority' >&2; exit 1; fi

# Store custom DNS and two separately-labelled proxy publications in desired state. The real
# dnsmasq/nginx reachability checks remain private-LAN-only; "external_tls" here means an
# independently configured exposure intent, never a host/public socket.
post_plugin "$vm_b" "$port_b" dns.core upsert '{"id":"node-a","name":"app.mesh.test","record_type":"A","value":"192.168.251.1","ttl_seconds":60}' >/dev/null
post_plugin "$vm_a" "$port_a" vpn.reverse-proxy upsert '{"id":"shared-internal","app_id":"shared","hostname":"app.mesh.test","bind_address":"192.168.251.1","upstream_port":9080,"mode":"vpn_only"}' >/dev/null
post_plugin "$vm_c" "$port_c" vpn.reverse-proxy upsert '{"id":"shared-external-simulated","app_id":"shared","hostname":"app.external.test","bind_address":"192.168.251.6","upstream_port":9080,"mode":"external_tls"}' >/dev/null
ssh_vm "$vm_b" "$port_b" "printf 'address=/app.mesh.test/192.168.251.1\\n' > /etc/dnsmasq.d/homekhelper-three.conf; systemctl restart dnsmasq; getent hosts app.mesh.test | grep -q 192.168.251.1"
# Both reverse proxy intents terminate in Nginx on the private test links. They are separately
# persisted, while the test checks prove neither has created a host/public listener.
ssh_vm "$vm_b" "$port_b" 'curl -fsS --cacert /etc/homekhelper-three-ca.pem https://192.168.251.1:9443/api/v1/health >/dev/null; curl -fsS --cacert /etc/homekhelper-three-ca.pem https://192.168.251.6:9443/api/v1/health >/dev/null'
ssh_vm "$vm_a" "$port_a" 'test -f /var/lib/homekhelper-three-volumes/app-data/node-marker; btrfs subvolume delete /var/lib/homekhelper-three-volumes/app-data >/dev/null; test ! -e /var/lib/homekhelper-three-volumes/app-data'
ssh_vm "$vm_b" "$port_b" 'test "$(cat /var/lib/homekhelper-three-volumes/app-data/node-marker)" = nodes-three-b'
ssh_vm "$vm_c" "$port_c" 'test "$(cat /var/lib/homekhelper-three-volumes/app-data/node-marker)" = nodes-three-c'

printf '%s\n' 'Three-node isolated mesh/primary-secondary, latency failover, private DNS/proxy intent, and Btrfs-volume isolation gate passed.'
