#!/usr/bin/env bash
# Opt-in acceptance gate for the distributed HomeKhelper topology.  It creates three Debian
# guests and six QEMU socket NICs, all bound to 127.0.0.1.  It never changes host routes, DNS,
# firewall/NAT, block devices, or listeners reachable outside the host.  Each guest gets a
# separate qcow2 /dev/vdb that this test formats as Btrfs only after explicitly checking it.
#
# Covers: independent mesh, primary-secondary policy delivery, unanimous primary handover and
# partial-delivery recovery over peer HTTPS, three-peer HTTPS enrollment,
# real unprivileged API/session/CSRF ACL checks for apps and files (including deny precedence),
# same-origin browser WebSocket forwarding with a source-signed grant and authorized echo,
# multi-client endpoint distribution/stickiness/restart/failover, authenticated RTT measurement,
# private DNS desired state + resolver, internal and
# externally-labelled (but private-LAN-only) reverse proxy publications, Btrfs volume isolation,
# guest-only netem RTT preference, and real proxy transport failover/recovery. Proxy routing is
# intentionally *not* an authorization boundary: the final user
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
readonly topology_image_mode="${HOMEKHELPER_NODES_THREE_VM_MODE:-online}"
readonly preflight_only="${HOMEKHELPER_NODES_THREE_VM_PREFLIGHT_ONLY:-0}"
[[ $preflight_only == 0 || $preflight_only == 1 ]] || { echo 'HOMEKHELPER_NODES_THREE_VM_PREFLIGHT_ONLY must be 0 or 1' >&2; exit 2; }
readonly preserve_failure_diagnostics="${HOMEKHELPER_NODES_THREE_VM_PRESERVE_FAILURE_DIAGNOSTICS:-0}"
[[ $preserve_failure_diagnostics == 0 || $preserve_failure_diagnostics == 1 ]] || {
    echo 'HOMEKHELPER_NODES_THREE_VM_PRESERVE_FAILURE_DIAGNOSTICS must be 0 or 1' >&2
    exit 2
}
readonly offline_base_image="${HOMEKHELPER_NODES_THREE_VM_BASE_IMAGE:-}"
readonly offline_base_image_sha256="${HOMEKHELPER_NODES_THREE_VM_BASE_IMAGE_SHA256:-}"
readonly vm_a="${HOMEKHELPER_NODES_THREE_VM_A_ROOT:-$vm_root_directory/homekhelper-three-a-$run_id}"
readonly vm_b="${HOMEKHELPER_NODES_THREE_VM_B_ROOT:-$vm_root_directory/homekhelper-three-b-$run_id}"
readonly vm_c="${HOMEKHELPER_NODES_THREE_VM_C_ROOT:-$vm_root_directory/homekhelper-three-c-$run_id}"
readonly offline_preflight_root="$vm_root_directory/homekhelper-three-preflight-$run_id"
readonly supplied_candidate_directory="${HOMEKHELPER_NODES_THREE_VM_SIGNED_CANDIDATE_DIR:-}"
readonly port_a="${HOMEKHELPER_NODES_THREE_VM_A_SSH_PORT:-2251}"
readonly port_b="${HOMEKHELPER_NODES_THREE_VM_B_SSH_PORT:-2252}"
readonly port_c="${HOMEKHELPER_NODES_THREE_VM_C_SSH_PORT:-2253}"
readonly offline_preflight_port="${HOMEKHELPER_NODES_THREE_VM_PREFLIGHT_SSH_PORT:-2250}"
latency_netem_active=0
password=$(openssl rand -base64 24 | tr -d '\n')
certificates=''
candidate_artifact_directory=''
candidate_artifact_owned=false

case "$topology_image_mode" in
    online)
        if [[ -n $offline_base_image || -n $offline_base_image_sha256 ]]; then
            [[ -n $offline_base_image && -n $offline_base_image_sha256 ]] || {
                echo 'a cached Debian image in online mode requires both its path and SHA-256' >&2
                exit 2
            }
            [[ -f $offline_base_image && ! -L $offline_base_image ]] || {
                echo 'cached Debian QCOW image must be a regular, non-symlink file' >&2
                exit 2
            }
            [[ $offline_base_image_sha256 =~ ^[[:xdigit:]]{64}$ ]] || {
                echo 'cached Debian QCOW SHA-256 must be 64 hexadecimal characters' >&2
                exit 2
            }
        fi
        ;;
    offline)
        [[ -n $offline_base_image && -n $offline_base_image_sha256 ]] || {
            echo 'offline mode requires HOMEKHELPER_NODES_THREE_VM_BASE_IMAGE and HOMEKHELPER_NODES_THREE_VM_BASE_IMAGE_SHA256' >&2
            exit 2
        }
        [[ -f $offline_base_image && ! -L $offline_base_image ]] || {
            echo 'offline Debian QCOW image must be a regular, non-symlink file' >&2
            exit 2
        }
        [[ $offline_base_image_sha256 =~ ^[[:xdigit:]]{64}$ ]] || {
            echo 'offline Debian QCOW SHA-256 must be 64 hexadecimal characters' >&2
            exit 2
        }
        ;;
    *)
        echo 'HOMEKHELPER_NODES_THREE_VM_MODE must be online or offline' >&2
        exit 2
        ;;
esac
offline_mode=0
if [[ $topology_image_mode == offline ]]; then offline_mode=1; fi
readonly offline_mode

for required in openssl qemu-img; do command -v "$required" >/dev/null || { echo "missing $required" >&2; exit 1; }; done
[[ ! -e $vm_a && ! -e $vm_b && ! -e $vm_c ]] || { echo 'refusing to reuse a three-node test directory' >&2; exit 2; }
if [[ $offline_mode == 1 ]]; then
    verified_base_sha256=$("$root_directory/tools/nodes_offline_base.sh" verify "$offline_base_image" | cut -d ' ' -f 1)
    [[ ${verified_base_sha256,,} == ${offline_base_image_sha256,,} ]] || {
        echo 'offline Debian image SHA-256 does not match the verified package-complete image' >&2
        exit 2
    }
    [[ ! -e $offline_preflight_root ]] || { echo 'refusing to reuse an offline preflight VM directory' >&2; exit 2; }
    [[ $offline_preflight_port != "$port_a" && $offline_preflight_port != "$port_b" && $offline_preflight_port != "$port_c" ]] || {
        echo 'offline preflight SSH port must differ from all three guest ports' >&2
        exit 2
    }
fi

shutdown_vm() {
    local root=$1 port=$2
    if [[ -f $root/id_ed25519 && -f $root/known_hosts ]]; then
        ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$root/known_hosts" -i "$root/id_ed25519" -p "$port" root@127.0.0.1 'shutdown -h now' >/dev/null 2>&1 || true
    fi
    if [[ -s $root/qemu.pid ]] && kill -0 "$(<"$root/qemu.pid")" 2>/dev/null; then kill "$(<"$root/qemu.pid")" 2>/dev/null || true; fi
    rm -rf -- "$root"
}
cleanup() {
    local status=$?
    if [[ ${latency_netem_active:-0} == 1 ]]; then
        clear_guest_latency_netem "$vm_a" "$port_a" || true
    fi
    if [[ $offline_mode == 1 ]]; then
        shutdown_vm "$offline_preflight_root" "$offline_preflight_port"
    fi
    if (( status != 0 )) && [[ $preserve_failure_diagnostics == 1 ]]; then
        local diagnostic_directory="$vm_root_directory/homekhelper-three-diagnostics-$run_id"
        install --directory --mode 0700 "$diagnostic_directory"
        for spec in "a:$vm_a:$port_a" "b:$vm_b:$port_b" "c:$vm_c:$port_c"; do
            IFS=: read -r name root port <<< "$spec"
            if [[ -s $root/qemu.pid ]] && kill -0 "$(<"$root/qemu.pid")" 2>/dev/null; then
                ssh_vm "$root" "$port" 'journalctl --no-pager -u homekhelperd -n 80; tail -n 40 /var/log/nginx/error.log 2>/dev/null || true' \
                    >"$diagnostic_directory/node-$name.log" 2>&1 || true
            fi
        done
        printf 'Preserved node and proxy diagnostic tails at %s\n' "$diagnostic_directory" >&2
    fi
    shutdown_vm "$vm_c" "$port_c"
    shutdown_vm "$vm_b" "$port_b"
    shutdown_vm "$vm_a" "$port_a"
    [[ -z $certificates ]] || rm -rf -- "$certificates"
    if [[ $candidate_artifact_owned == true ]]; then
        rm -rf -- "$candidate_artifact_directory"
    fi
    unset password
}
trap cleanup EXIT
certificates=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-three-node-certs.XXXXXX")
if [[ -n $supplied_candidate_directory ]]; then
    candidate_artifact_directory=$(cd -- "$supplied_candidate_directory" && pwd)
else
    candidate_artifact_directory=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-three-node-candidate.XXXXXX")
    candidate_artifact_owned=true
fi

ssh_vm() {
    local root=$1 port=$2; shift 2
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$root/known_hosts" -i "$root/id_ed25519" -p "$port" root@127.0.0.1 "$@"
}
ssh_vm_with_password() {
    local root=$1 port=$2 key value environment=''
    shift 2
    while (($#)); do
        (($# >= 2)) || { echo 'missing value for remote environment key' >&2; return 2; }
        key=$1 value=$2
        shift 2
        [[ $key =~ ^[A-Z_][A-Z0-9_]*$ ]] || { echo 'invalid remote environment key' >&2; return 2; }
        printf -v statement 'export %s=%q\n' "$key" "$value"
        environment+=$statement
    done
    # Keep the bootstrap password out of the remote command line and environment assignment.
    # NUL is not valid in the generated base64 value, so it provides an unambiguous first field.
    { printf '%s\0' "$password"; printf '%s' "$environment"; cat; } | ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$root/known_hosts" -i "$root/id_ed25519" -p "$port" root@127.0.0.1 \
        'IFS= read -r -d "" PASSWORD; export PASSWORD; exec bash -s'
}
copy_vm() {
    local root=$1 port=$2 source=$3 destination=$4
    scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$root/known_hosts" -i "$root/id_ed25519" -P "$port" "$source" "root@127.0.0.1:$destination"
}
provision() {
    local root=$1 name=$2 port=$3 links=$4
    HOMEKHELPER_PROVISION_VM=1 HOMEKHELPER_VM_IMAGE_MODE="$topology_image_mode" \
        HOMEKHELPER_VM_BASE_IMAGE="$offline_base_image" \
        HOMEKHELPER_VM_BASE_IMAGE_SHA256="$offline_base_image_sha256" \
        HOMEKHELPER_VM_ROOT="$root" HOMEKHELPER_VM_NAME="$name" \
        HOMEKHELPER_VM_HOSTNAME="$name" HOMEKHELPER_VM_SSH_PORT="$port" \
        HOMEKHELPER_VM_BTRFS_DISK_SIZE=2G HOMEKHELPER_VM_LAN_LINKS="$links" \
        "$root_directory/tools/provision_debian13_vm.sh"
    verify_vm_network "$root" 2 "$offline_mode"
    if [[ $topology_image_mode == offline ]]; then
        verify_offline_guest_dependencies "$root" "$port"
    fi
    HOMEKHELPER_VM_ROOT="$root" HOMEKHELPER_VM_SSH_PORT="$port" \
        HOMEKHELPER_VM_OFFLINE="$offline_mode" \
        HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_artifact_directory" \
        "$root_directory/tools/install_vm_e2e.sh"
}

verify_offline_guest_dependencies() {
    local root=$1 port=$2
    ssh_vm "$root" "$port" 'bash -s' <<'REMOTE'
set -euo pipefail
packages=(acl iproute2 nginx dnsmasq dnsutils btrfs-progs python3-websockets curl openssl)
commands=(setfacl nginx dnsmasq dig mkfs.btrfs btrfs python3 curl openssl systemctl journalctl ip tc)
for package in "${packages[@]}"; do
    status=$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)
    [[ $status == installed ]] || { printf 'offline guest missing required package: %s\n' "$package" >&2; exit 2; }
done
for command in "${commands[@]}"; do
    command -v "$command" >/dev/null || { printf 'offline guest missing required command: %s\n' "$command" >&2; exit 2; }
done
python3 -c 'import websockets' || { echo 'offline guest is missing Python websockets' >&2; exit 2; }
REMOTE
}
verify_vm_network() {
    local root=$1 expected_socket_links=$2 require_restricted_user_network=$3
    local pid_file="$root/qemu.pid"
    [[ -s $pid_file ]] || { echo "missing QEMU pid file for $root" >&2; return 1; }
    python3 - "$pid_file" "$expected_socket_links" "$require_restricted_user_network" <<'PY'
import pathlib, sys
pid = pathlib.Path(sys.argv[1]).read_text().strip()
args = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
args = [arg.decode(errors="replace") for arg in args if arg]
sockets = [arg for arg in args if arg.startswith("socket,id=homekhelperlan")]
expected = int(sys.argv[2])
if len(sockets) != expected:
    raise SystemExit(f"expected {expected} private socket NICs, found {len(sockets)}: {sockets}")
for endpoint in sockets:
    if not ("listen=127.0.0.1:" in endpoint or "connect=127.0.0.1:" in endpoint):
        raise SystemExit(f"QEMU socket NIC is not loopback-only: {endpoint}")
if sys.argv[3] == "1":
    restricted = any(
        arg.startswith("user,restrict=on,")
        and "hostfwd=tcp:127.0.0.1:" in arg
        for arg in args
    )
    if not restricted:
        raise SystemExit("offline QEMU user NIC must use restrict=on and loopback-only SSH forwarding")
PY
}

# AB, AC and BC are distinct /30 QEMU point-to-point links.  There is no bridge, tap device or
# route on the host.  This gives every node independent direct paths to the other two nodes.
# Before provisioning the topology, boot one temporary isolated guest from the supplied image
# and verify that every package/tool required by the 3VM scenario is already installed. This
# catches an incompatible cache before creating the three test guests and never runs apt.
if [[ $offline_mode == 1 ]]; then
    HOMEKHELPER_PROVISION_VM=1 HOMEKHELPER_VM_IMAGE_MODE=offline \
        HOMEKHELPER_VM_BASE_IMAGE="$offline_base_image" \
        HOMEKHELPER_VM_BASE_IMAGE_SHA256="$offline_base_image_sha256" \
        HOMEKHELPER_VM_ROOT="$offline_preflight_root" \
        HOMEKHELPER_VM_NAME=nodes-three-preflight \
        HOMEKHELPER_VM_HOSTNAME=nodes-three-preflight \
        HOMEKHELPER_VM_SSH_PORT="$offline_preflight_port" \
        "$root_directory/tools/provision_debian13_vm.sh"
    verify_vm_network "$offline_preflight_root" 0 1
    verify_offline_guest_dependencies "$offline_preflight_root" "$offline_preflight_port"
    shutdown_vm "$offline_preflight_root" "$offline_preflight_port"
    if [[ $preflight_only == 1 ]]; then
        echo 'Offline three-node image preflight passed; no topology guests were provisioned.'
        exit 0
    fi
fi

# All three guests consume one exact verified candidate. The default path creates a candidate for
# standalone use; acceptance can supply its already verified record to keep every gate on the
# identical artifact.
if [[ -n $supplied_candidate_directory ]]; then
    "$root_directory/tools/candidate_artifact.sh" verify "$candidate_artifact_directory"
elif [[ $offline_mode == 1 ]]; then
    (cd -- "$root_directory" && CARGO_NET_OFFLINE=true cargo build --locked --jobs 1 --release -p homekhelperd)
    CARGO_NET_OFFLINE=true "$root_directory/tools/candidate_artifact.sh" create "$candidate_artifact_directory"
else
    (cd -- "$root_directory" && cargo build --locked --jobs 1 --release -p homekhelperd)
    "$root_directory/tools/candidate_artifact.sh" create "$candidate_artifact_directory"
fi

provision "$vm_a" nodes-three-a "$port_a" 'listen,25370,192.168.251.1/30,52:54:00:25:01:01;listen,25371,192.168.251.5/30,52:54:00:25:02:01'
provision "$vm_b" nodes-three-b "$port_b" 'connect,25370,192.168.251.2/30,52:54:00:25:01:02;listen,25372,192.168.251.9/30,52:54:00:25:03:01'
provision "$vm_c" nodes-three-c "$port_c" 'connect,25371,192.168.251.6/30,52:54:00:25:02:02;connect,25372,192.168.251.10/30,52:54:00:25:03:02'

openssl req -x509 -new -nodes -newkey rsa:2048 -days 1 -sha256 \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$certificates/ca.key" -out "$certificates/ca.pem" \
    -subj '/CN=HomeKhelper three node test CA' >/dev/null 2>&1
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
    ssh_vm_with_password "$root" "$port" OFFLINE_MODE "$offline_mode" NGINX_LISTENS "$nginx_listens" NODE_LINKS "$links" <<'REMOTE'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
# scp preserves the private 0600 mode created by openssl. The CA certificate is public and the
# unprivileged daemon must be able to read it when initializing the node transport.
chmod 0644 /etc/homekhelper-three-ca.pem
# Debian's first-boot unattended-upgrades service may still hold dpkg's lock when a
# freshly provisioned guest reaches this point. Wait for that boundedly instead of
# failing the three-node run on an initialization race.
if [[ $OFFLINE_MODE == 1 ]]; then
    for package in acl nginx dnsmasq dnsutils btrfs-progs python3-websockets curl openssl; do
        status=$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)
        [[ $status == installed ]] || { printf 'offline guest missing required package: %s\n' "$package" >&2; exit 2; }
    done
else
    apt-get -o DPkg::Lock::Timeout=300 update --quiet
    apt-get -o DPkg::Lock::Timeout=300 install --yes --quiet iproute2 nginx dnsmasq dnsutils btrfs-progs python3-websockets
fi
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
    location / {
        proxy_pass http://127.0.0.1:9080;
        proxy_set_header Host \$http_host;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
    }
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
    printf 'NODES_E2E_OPERATION node=%s plugin=%s operation=%s\n' "$root" "$plugin" "$operation" >&2
    encoded=$(printf %s "$payload" | base64 -w0)
    ssh_vm_with_password "$root" "$port" PLUGIN "$plugin" OP "$operation" BODY "$encoded" <<'REMOTE'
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
token() { ssh_vm_with_password "$1" "$2" <<'REMOTE'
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
    local root=$1 port=$2 fixture=$3 expected_local_node_id=''
    if [[ $fixture == secondary-fail-closed || $fixture == secondary-after-handover ]]; then
        case "$root" in
            */homekhelper-three-a-*) expected_local_node_id=node-a ;;
            */homekhelper-three-b-*) expected_local_node_id=node-b ;;
            */homekhelper-three-c-*) expected_local_node_id=node-c ;;
            *) echo 'secondary fixture requires an A, B or C test node' >&2; return 2 ;;
        esac
    fi
    ssh_vm_with_password "$root" "$port" FIXTURE "$fixture" \
        EXPECTED_LOCAL_NODE_ID "$expected_local_node_id" <<'REMOTE'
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
expect_admin_status() {
    local wanted=$1 endpoint=$2 body=$3 actual
    actual=$(curl -sS -o /dev/null -w '%{http_code}' -b "$admin_jar" -H "x-csrf-token: $csrf" \
        -H content-type:application/json --data "$body" "http://127.0.0.1:9080$endpoint")
    [[ $actual == "$wanted" ]] || { echo "admin fixture expected HTTP $wanted from $endpoint, got $actual" >&2; exit 1; }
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
    for username in mesh-user-2 mesh-user-3 mesh-user-4 mesh-user-5 mesh-user-6 mesh-user-7; do
      admin_post /api/v1/users "$(python3 - "$username" <<'PY'
import json,sys
print(json.dumps({'username':sys.argv[1], 'display_name':'Three node balancing user', 'password':'three-node-user-password', 'administrator':False}))
PY
)" >/dev/null
      admin_post /api/v1/groups/mesh-family/members "$(python3 - "$username" <<'PY'
import json,sys
print(json.dumps({'username':sys.argv[1], 'member':True}))
PY
)" >/dev/null
    done
    admin_post /api/v1/plugins/apps.core/operations/upsert '{"id":"mesh-allowed","name":"Mesh allowed","url":"https://allowed.mesh.test","embed_url":null,"icon":null,"enabled":true}' >/dev/null
    admin_post /api/v1/plugins/apps.core/operations/upsert '{"id":"mesh-denied","name":"Mesh denied","url":"https://denied.mesh.test","embed_url":null,"icon":null,"enabled":true}' >/dev/null
    admin_post /api/v1/plugins/apps.core/operations/upsert '{"id":"mesh-open","name":"Cross-node app","url":"https://local.mesh.test","embed_url":null,"icon":null,"enabled":true}' >/dev/null
    admin_post /api/v1/plugins/files.core/operations/write_text '{"path":"mesh/allowed.txt","content":"mesh-allowed"}' >/dev/null
    admin_post /api/v1/plugins/files.core/operations/write_text '{"path":"mesh/denied.txt","content":"mesh-denied"}' >/dev/null
    for rule in \
      '{"id":"mesh-app-space","priority":100,"subject":{"group":"mesh-family"},"resource":"plugin:apps.core","action":"plugin.view","effect":"allow"}' \
      '{"id":"mesh-app-allowed","priority":100,"subject":{"group":"mesh-family"},"resource":"app:mesh-allowed","action":"app.view","effect":"allow"}' \
      '{"id":"mesh-app-open","priority":100,"subject":{"group":"mesh-family"},"resource":"app:mesh-open","action":"app.open","effect":"allow"}' \
      '{"id":"mesh-app-denied-allow","priority":100,"subject":{"group":"mesh-family"},"resource":"app:mesh-denied","action":"app.view","effect":"allow"}' \
      '{"id":"mesh-app-denied","priority":100,"subject":{"group":"mesh-family"},"resource":"app:mesh-denied","action":"app.view","effect":"deny"}' \
      '{"id":"mesh-files-allow","priority":100,"subject":{"group":"mesh-family"},"resource":"file:/mesh/*","action":"files.read","effect":"allow"}' \
      '{"id":"mesh-files-deny","priority":100,"subject":{"group":"mesh-family"},"resource":"file:/mesh/denied.txt","action":"files.read","effect":"deny"}'; do upsert_rule "$rule"; done
    user_login mesh-user
    assert_visible_apps mesh-allowed
    expect_status 200 "$user_jar" /api/v1/plugins/files.core/operations/read_text '{"path":"mesh/allowed.txt"}'
    expect_status 403 "$user_jar" /api/v1/plugins/files.core/operations/read_text '{"path":"mesh/denied.txt"}'
    ;;
  secondary-after-handover)
    # The new primary's signed snapshot must preserve the existing allow/deny decision on both
    # secondaries. Neither secondary may become a policy authority or report crash failover.
    user_login replicated-user
    assert_visible_apps replicated-allowed
    expect_status 200 "$user_jar" /api/v1/plugins/files.core/operations/read_text '{"path":"replicated/allowed.txt"}'
    expect_status 403 "$user_jar" /api/v1/plugins/files.core/operations/read_text '{"path":"replicated/denied.txt"}'
    expect_admin_status 400 /api/v1/policy/rules \
      '{"id":"post-handover-secondary-write","priority":200,"subject":{"group":"replicated-family"},"resource":"app:replicated-allowed","action":"app.view","effect":"allow"}'
    node_status=$(admin_post /api/v1/plugins/nodes.core/operations/status '{}')
    printf '%s' "$node_status" | python3 -c '
import json,sys
configuration=json.load(sys.stdin)["configuration"]
assert configuration["local_node_id"] == sys.argv[1], configuration
assert configuration["master_node_id"] == "node-b", configuration
' "$EXPECTED_LOCAL_NODE_ID"
    leadership=$(admin_post /api/v1/plugins/nodes.primary-secondary/operations/status '{}')
    printf '%s' "$leadership" | python3 -c '
import json,sys
status=json.load(sys.stdin)
assert status["primary_node_id"] == "node-b", status
assert status["leadership"]["graceful_handover_supported"] is True, status
assert status["leadership"]["crash_failover_supported"] is False, status
assert status["leadership"]["automatic_transfer"] is False, status
'
    ;;
  mesh-independent)
    # The same local identity on Node B receives no ACL.  Mesh endpoint discovery must not
    # replicate ordinary policy: a user cannot inherit A's grants merely by sharing a username.
    create_user_and_group mesh-user mesh-family
    for username in mesh-user-2 mesh-user-3 mesh-user-4 mesh-user-5 mesh-user-6 mesh-user-7; do
      admin_post /api/v1/users "$(python3 - "$username" <<'PY'
import json,sys
print(json.dumps({'username':sys.argv[1], 'display_name':'Three node balancing user', 'password':'three-node-user-password', 'administrator':False}))
PY
)" >/dev/null
    done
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
  secondary-fail-closed)
    # A secondary keeps the last signed policy if the primary disappears, but cannot create a
    # local authority or promote itself. Check through real authenticated API routes.
    user_login replicated-user
    assert_visible_apps replicated-allowed
    expect_status 200 "$user_jar" /api/v1/plugins/files.core/operations/read_text '{"path":"replicated/allowed.txt"}'
    expect_status 403 "$user_jar" /api/v1/plugins/files.core/operations/read_text '{"path":"replicated/denied.txt"}'
    expect_admin_status 400 /api/v1/policy/rules \
      '{"id":"secondary-local-forbidden","priority":200,"subject":{"group":"replicated-family"},"resource":"app:replicated-denied","action":"app.view","effect":"allow"}'
    expect_admin_status 400 /api/v1/plugins/nodes.core/operations/configure \
      "{\"mode\":\"master_slave\",\"local_node_id\":\"$EXPECTED_LOCAL_NODE_ID\",\"master_node_id\":\"$EXPECTED_LOCAL_NODE_ID\"}"
    node_status=$(admin_post /api/v1/plugins/nodes.core/operations/status '{}')
    printf '%s' "$node_status" | python3 -c '
import json,sys
status=json.load(sys.stdin)
configuration=status["configuration"]
assert configuration["mode"] == "master_slave", configuration
assert configuration["local_node_id"] == sys.argv[1], configuration
assert configuration["master_node_id"] == "node-a", configuration
' "$EXPECTED_LOCAL_NODE_ID"
    rules=$(curl -fsS -b "$admin_jar" "http://127.0.0.1:9080/api/v1/policy/rules")
    printf '%s' "$rules" | python3 -c '
import hashlib,json,sys
rules=json.load(sys.stdin)
ids={rule["id"] for rule in rules}
assert "secondary-local-forbidden" not in ids, ids
expected={"node-policy."+hashlib.sha256(("node-a\n"+source_id).encode()).digest()[:16].hex() for source_id in (
    "primary-app-space", "primary-app-allowed", "primary-app-denied-allow",
    "primary-app-denied", "primary-files-allow", "primary-files-deny",
)}
assert expected <= ids, (expected, ids)
'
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

# Policy changes are delivered by the primary's event-driven replication worker. Poll only through
# authenticated ACL reads of the expected local result; a guessed manual export sequence could
# already have been consumed by automatic delivery and would not test this path.
wait_for_policy_replication() {
    local root=$1 port=$2 attempt
    for attempt in {1..15}; do
        if run_acl_fixture "$root" "$port" secondary-assert >/dev/null 2>&1; then
            printf 'primary policy became effective on %s after %s check(s)\n' "$root" "$attempt"
            return 0
        fi
        sleep 2
    done
    echo "primary policy did not become effective on $root within 30 seconds" >&2
    return 1
}

enable_secure_browser_routing() {
    local root=$1 port=$2
    ssh_vm "$root" "$port" 'set -euo pipefail
override=/etc/systemd/system/homekhelperd.service.d/three-node.conf
grep -qx "Environment=HOMEKHELPER_EXTERNAL_TLS=true" "$override" || printf "%s\\n" "Environment=HOMEKHELPER_EXTERNAL_TLS=true" >> "$override"
systemctl daemon-reload
systemctl restart homekhelperd
for attempt in {1..30}; do
    if curl -fsS http://127.0.0.1:9080/api/v1/health >/dev/null; then exit 0; fi
    sleep 1
done
systemctl --no-pager --full status homekhelperd >&2 || true
journalctl --no-pager -u homekhelperd -n 80 >&2 || true
exit 1'
}

disable_secure_browser_routing() {
    local root=$1 port=$2
    ssh_vm "$root" "$port" 'set -euo pipefail
override=/etc/systemd/system/homekhelperd.service.d/three-node.conf
sed -i "/^Environment=HOMEKHELPER_EXTERNAL_TLS=true$/d" "$override"
systemctl daemon-reload
systemctl restart homekhelperd
for attempt in {1..30}; do
    if curl -fsS http://127.0.0.1:9080/api/v1/health >/dev/null; then exit 0; fi
    sleep 1
done
systemctl --no-pager --full status homekhelperd >&2 || true
journalctl --no-pager -u homekhelperd -n 80 >&2 || true
exit 1'
}

set_cross_node_app_acl() {
    local root=$1 port=$2 effect=$3
    ssh_vm_with_password "$root" "$port" EFFECT "$effect" <<'REMOTE'
set -euo pipefail
jar=$(mktemp); trap 'rm -f -- "$jar"' EXIT
login=$(curl --fail --silent --show-error --cacert /etc/homekhelper-three-ca.pem -c "$jar" \
    -H content-type:application/json --data "$(python3 - "$PASSWORD" <<'PY'
import json,sys
print(json.dumps({'username':'three-admin','password':sys.argv[1]}))
PY
)" https://192.168.251.2:9443/api/v1/auth/login)
csrf=$(printf %s "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
curl --fail --silent --show-error --cacert /etc/homekhelper-three-ca.pem -b "$jar" \
    -H "x-csrf-token: $csrf" -H content-type:application/json \
    --data "$(python3 - "$EFFECT" <<'PY'
import json,sys
print(json.dumps({'id':'cross-node-open-allow','priority':100,'subject':{'group':'mesh-family'},'resource':'app:mesh-open','action':'app.open','effect':'allow'}))
PY
)" https://192.168.251.2:9443/api/v1/policy/rules >/dev/null
if [[ $EFFECT == deny ]]; then
    curl --fail --silent --show-error --cacert /etc/homekhelper-three-ca.pem -b "$jar" \
        -H "x-csrf-token: $csrf" -H content-type:application/json \
        --data '{"id":"cross-node-open-deny","priority":100,"subject":{"group":"mesh-family"},"resource":"app:mesh-open","action":"app.open","effect":"deny"}' \
        https://192.168.251.2:9443/api/v1/policy/rules >/dev/null
else
    curl --fail --silent --show-error --cacert /etc/homekhelper-three-ca.pem -b "$jar" \
        -H "x-csrf-token: $csrf" -X DELETE https://192.168.251.2:9443/api/v1/policy/rules/cross-node-open-deny >/dev/null
fi
REMOTE
}

set_source_cross_node_app_acl() {
    local root=$1 port=$2 effect=$3
    ssh_vm_with_password "$root" "$port" EFFECT "$effect" <<'REMOTE'
set -euo pipefail
jar=$(mktemp); trap 'rm -f -- "$jar"' EXIT
login=$(curl --fail --silent --show-error --cacert /etc/homekhelper-three-ca.pem -c "$jar" \
    -H content-type:application/json --data "$(python3 - "$PASSWORD" <<'PY'
import json,sys
print(json.dumps({'username':'three-admin','password':sys.argv[1]}))
PY
)" https://192.168.251.1:9443/api/v1/auth/login)
csrf=$(printf %s "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
if [[ $EFFECT == deny ]]; then
    curl --fail --silent --show-error --cacert /etc/homekhelper-three-ca.pem -b "$jar" \
        -H "x-csrf-token: $csrf" -H content-type:application/json \
        --data '{"id":"cross-node-source-deny","priority":100,"subject":{"group":"mesh-family"},"resource":"app:mesh-open","action":"app.open","effect":"deny"}' \
        https://192.168.251.1:9443/api/v1/policy/rules >/dev/null
else
    curl --fail --silent --show-error --cacert /etc/homekhelper-three-ca.pem -b "$jar" \
        -H "x-csrf-token: $csrf" -X DELETE \
        https://192.168.251.1:9443/api/v1/policy/rules/cross-node-source-deny >/dev/null
fi
REMOTE
}

run_cross_node_app_open() {
    local source_root=$1 source_port=$2 expected_status=$3 replay=${4:-false}
    ssh_vm_with_password "$source_root" "$source_port" EXPECTED_STATUS "$expected_status" REPLAY "$replay" <<'REMOTE'
set -euo pipefail
jar=$(mktemp); handoff_file=$(mktemp); form_file=$(mktemp); headers=$(mktemp); body=$(mktemp)
trap 'rm -f -- "$jar" "$handoff_file" "$form_file" "$headers" "$body"' EXIT
login=$(curl --fail --silent --show-error --cacert /etc/homekhelper-three-ca.pem -c "$jar" \
    -H content-type:application/json --data "$(python3 - <<'PY'
import json
print(json.dumps({'username':'mesh-user','password':'three-node-user-password'}))
PY
)" https://192.168.251.1:9443/api/v1/auth/login)
csrf=$(printf %s "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
open_status=$(curl --silent --show-error --cacert /etc/homekhelper-three-ca.pem -o "$body" -w '%{http_code}' \
    -b "$jar" -H "x-csrf-token: $csrf" -H content-type:application/json --data '{}' \
    https://192.168.251.1:9443/api/v1/apps/mesh-open/open)
[[ $open_status == 200 ]] || { echo "source app-open returned HTTP $open_status: $(cat "$body")" >&2; exit 1; }
python3 - "$body" <<'PY'
import json,sys
result=json.load(open(sys.argv[1]))
assert result['mode']=='handoff', result
assert result['handoff']['audience_node_id']=='node-b', result
assert result['handoff']['resource']=='app:mesh-open', result
assert result['handoff']['action']=='app.open', result
assert result['handoff']['endpoint']=='https://192.168.251.2:9443/', result
assert result['redemption_url']=='https://192.168.251.2:9443/api/v1/apps/mesh-open/redeem', result
with open(sys.argv[1]+'.handoff','w') as output:
    json.dump(result['handoff'],output,separators=(',',':'))
PY
mv "$body.handoff" "$handoff_file"
python3 - "$handoff_file" "$form_file" <<'PY'
import json,sys,urllib.parse
handoff=json.load(open(sys.argv[1]))
with open(sys.argv[2],'w') as output:
    output.write(urllib.parse.urlencode({'handoff':json.dumps(handoff,separators=(',',':'))}))
PY
chmod 600 "$handoff_file" "$form_file"
redemption_url=https://192.168.251.2:9443/api/v1/apps/mesh-open/redeem
redeem_status=$(curl --silent --show-error --cacert /etc/homekhelper-three-ca.pem -D "$headers" -o "$body" -w '%{http_code}' \
    -H content-type:application/x-www-form-urlencoded --data-binary "@$form_file" "$redemption_url")
[[ $redeem_status == "$EXPECTED_STATUS" ]] || { echo "destination app-open returned HTTP $redeem_status, expected $EXPECTED_STATUS: $(cat "$body")" >&2; exit 1; }
if [[ $EXPECTED_STATUS == 303 ]]; then
    tr -d '\r' < "$headers" | grep -qi '^location: https://192.168.251.2:9443/$' || { cat "$headers" >&2; exit 1; }
    if [[ $REPLAY == true ]]; then
        replay_status=$(curl --silent --show-error --cacert /etc/homekhelper-three-ca.pem -o "$body" -w '%{http_code}' \
            -H content-type:application/x-www-form-urlencoded --data-binary "@$form_file" "$redemption_url")
        [[ $replay_status == 403 ]] || { echo "app-open handoff replay returned HTTP $replay_status, expected 403" >&2; exit 1; }
    fi
fi
REMOTE
}

start_node_proxy_upstream() {
    local root=$1 port=$2 node_label=$3
    ssh_vm "$root" "$port" "NODE_LABEL=$(printf '%q' "$node_label") bash -s" <<'REMOTE'
set -euo pipefail
cat > /tmp/homekhelper-proxy-echo.py <<'PY'
import asyncio
import os
from http import HTTPStatus
from websockets.legacy.server import serve

async def process_request(path, headers):
    if path == "/ready":
        return HTTPStatus.OK, [("Content-Length", "2")], b"ok"
    if path.startswith("/health"):
        cookie = headers.get("Cookie", "")
        body = f"{os.environ['NODE_LABEL']}|{path}|{cookie}".encode()
        return HTTPStatus.OK, [
            ("Content-Type", "text/plain; charset=utf-8"),
            ("Set-Cookie", "proxy_app=isolated; Domain=localhost; Path=/; HttpOnly"),
            ("Content-Length", str(len(body))),
        ], body
    return None

async def echo(websocket, _path):
    async for message in websocket:
        if isinstance(message, str):
            await websocket.send(f"{os.environ['NODE_LABEL']}|{message}")
        else:
            await websocket.send(message)

async def main():
    async with serve(
        echo,
        "127.0.0.1",
        18901,
        process_request=process_request,
        origins=["http://127.0.0.1:18901"],
        subprotocols=["hkh-e2e-v1"],
        max_size=1024 * 1024,
    ):
        await asyncio.Future()

asyncio.run(main())
PY
nohup python3 /tmp/homekhelper-proxy-echo.py >/tmp/homekhelper-proxy-echo.log 2>&1 </dev/null &
for attempt in {1..20}; do
    if curl -fsS "http://127.0.0.1:18901/ready" >/dev/null; then exit 0; fi
    sleep 0.25
done
cat /tmp/homekhelper-proxy-echo.log >&2
exit 1
REMOTE
    post_plugin "$root" "$port" apps.core upsert \
        '{"id":"mesh-open","name":"Cross-node app","url":"http://127.0.0.1:18901/","embed_url":null,"icon":null,"enabled":true}' >/dev/null
}

# Apply and remove shaping only inside node A, on its two point-to-point guest NICs. The QEMU
# host side remains a loopback-bound socket; no host interface or route is changed.
apply_guest_latency_netem() {
    local root=$1 port=$2 delay_b=$3 delay_c=$4
    # Set before the remote mutation so the EXIT trap attempts cleanup even if the second qdisc
    # command fails after the first interface has already been shaped.
    latency_netem_active=1
    ssh_vm "$root" "$port" "B_DELAY=$(printf %q "$delay_b") C_DELAY=$(printf %q "$delay_c") bash -s" <<'REMOTE'
set -euo pipefail
interface_for_mac() {
    ip -o link show | awk -v mac="$1" 'tolower($0) ~ tolower(mac) { name=$2; sub(/:$/, "", name); print name; exit }'
}
to_b=$(interface_for_mac 52:54:00:25:01:01)
to_c=$(interface_for_mac 52:54:00:25:02:01)
test -n "$to_b" && test -n "$to_c" && test "$to_b" != "$to_c"
tc qdisc replace dev "$to_b" root netem delay "$B_DELAY"
tc qdisc replace dev "$to_c" root netem delay "$C_DELAY"
qdisc_b=$(tc qdisc show dev "$to_b")
qdisc_c=$(tc qdisc show dev "$to_c")
printf '%s\n%s\n' "$qdisc_b" "$qdisc_c"
grep -Fq "delay $B_DELAY" <<<"$qdisc_b"
grep -Fq "delay $C_DELAY" <<<"$qdisc_c"
REMOTE
}

clear_guest_latency_netem() {
    local root=$1 port=$2
    ssh_vm "$root" "$port" 'bash -s' <<'REMOTE'
set -euo pipefail
interface_for_mac() {
    ip -o link show | awk -v mac="$1" 'tolower($0) ~ tolower(mac) { name=$2; sub(/:$/, "", name); print name; exit }'
}
for mac in 52:54:00:25:01:01 52:54:00:25:02:01; do
    interface=$(interface_for_mac "$mac")
    if [[ -n $interface ]]; then tc qdisc del dev "$interface" root 2>/dev/null || true; fi
done
REMOTE
    latency_netem_active=0
}

assert_measured_minimum_route() {
    local root=$1 port=$2 expected_node=$3
    local observations selection
    observations=$(post "$root" "$port" measure_endpoint_latencies '{"resource":"app:mesh-open"}')
    selection=$(post "$root" "$port" select_endpoint '{"resource":"app:mesh-open"}')
    printf '%s\n%s\n' "$observations" "$selection" | python3 -c '
import json,sys
observations=json.loads(sys.stdin.readline())["observations"]
selection=json.loads(sys.stdin.readline())
assert len(observations)==2 and all(row["reachable"] for row in observations), observations
latencies={row["node_id"]:row["latency_millis"] for row in observations}
assert set(latencies)=={"node-b","node-c"}, latencies
fastest=min(latencies, key=latencies.get)
assert fastest==sys.argv[1], (latencies,sys.argv[1])
assert selection["latency_source"]=="measured", selection
assert selection["node_id"]==fastest, (selection,latencies)
print(f"Measured RTTs {latencies}; selected minimum-RTT node {fastest}")
' "$expected_node"
}

run_cross_node_app_proxy() {
    local source_root=$1 source_port=$2 expected_status=$3 expected_node=${4:-node-b} username=${5:-mesh-user}
    ssh_vm_with_password "$source_root" "$source_port" EXPECTED_STATUS "$expected_status" EXPECTED_NODE "$expected_node" USERNAME "$username" <<'REMOTE'
set -euo pipefail
jar=$(mktemp); headers=$(mktemp); body=$(mktemp)
trap 'rm -f -- "$jar" "$headers" "$body"' EXIT
login=$(curl --fail --silent --show-error --cacert /etc/homekhelper-three-ca.pem -c "$jar" \
    -H content-type:application/json --data "$(python3 - "$USERNAME" <<'PY'
import json
import sys
print(json.dumps({'username':sys.argv[1],'password':'three-node-user-password'}))
PY
)" https://192.168.251.1:9443/api/v1/auth/login)
printf '192.168.251.1\tFALSE\t/\tTRUE\t0\tapp_session\tvisible-to-app\n' >> "$jar"
status=$(curl --silent --show-error --connect-timeout 3 --max-time 20 --cacert /etc/homekhelper-three-ca.pem \
    -D "$headers" -o "$body" -w '%{http_code}' -b "$jar" \
    "https://192.168.251.1:9443/api/v1/apps/mesh-open/proxy/health?source=mesh")
[[ $status == "$EXPECTED_STATUS" ]] || { echo "cross-node proxy returned HTTP $status, expected $EXPECTED_STATUS: $(cat "$body")" >&2; exit 1; }
if [[ $EXPECTED_STATUS == 200 ]]; then
    grep -Fq "$EXPECTED_NODE|/health?source=mesh|app_session=visible-to-app" "$body" || { cat "$body" >&2; exit 1; }
    tr -d '\r' < "$headers" | grep -qi '^set-cookie: proxy_app=isolated; HttpOnly; Path=/api/v1/apps/mesh-open/proxy$' || { cat "$headers" >&2; exit 1; }
    ! grep -qi 'homekhelper_session=' "$body" || { echo 'HomeKhelper session cookie reached the app' >&2; exit 1; }
fi
REMOTE
}

run_balanced_proxy_request() {
    local source_root=$1 source_port=$2 username=$3 expected_node=$4
    ssh_vm_with_password "$source_root" "$source_port" USERNAME "$username" EXPECTED_NODE "$expected_node" <<'REMOTE'
set -euo pipefail
jar=$(mktemp); body=$(mktemp)
trap 'rm -f -- "$jar" "$body"' EXIT
curl --fail --silent --show-error --cacert /etc/homekhelper-three-ca.pem -c "$jar" \
    -H content-type:application/json --data "$(python3 - "$USERNAME" <<'PY'
import json,sys
print(json.dumps({'username':sys.argv[1],'password':'three-node-user-password'}))
PY
)" https://192.168.251.1:9443/api/v1/auth/login >/dev/null
printf '192.168.251.1\tFALSE\t/\tTRUE\t0\tapp_session\tvisible-to-app\n' >> "$jar"
curl --fail --silent --show-error --cacert /etc/homekhelper-three-ca.pem -b "$jar" \
    -o "$body" 'https://192.168.251.1:9443/api/v1/apps/mesh-open/proxy/health?source=mesh'
python3 - "$body" "$EXPECTED_NODE" <<'PY'
import sys
actual=open(sys.argv[1]).read()
expected=f"{sys.argv[2]}|/health?source=mesh|app_session=visible-to-app"
assert actual == expected, (actual, expected)
PY
printf '%s routed to %s\n' "$USERNAME" "$EXPECTED_NODE"
REMOTE
}

run_cross_node_app_websocket() {
    local source_root=$1 source_port=$2 expected_status=$3
    copy_vm "$source_root" "$source_port" "$root_directory/tools/nodes_websocket_probe.py" /tmp/homekhelper-nodes-websocket-probe.py
    if ! ssh_vm "$source_root" "$source_port" "EXPECTED_STATUS=$(printf '%q' "$expected_status") bash -s" <<'REMOTE'
set -euo pipefail
jar=$(mktemp); trap 'rm -f -- "$jar"' EXIT
curl --fail --silent --show-error --cacert /etc/homekhelper-three-ca.pem -c "$jar" \
    -H content-type:application/json --data '{"username":"mesh-user","password":"three-node-user-password"}' \
    https://192.168.251.1:9443/api/v1/auth/login >/dev/null
session=$(awk -F '\t' '$6 == "homekhelper_session" { print $7 }' "$jar")
test -n "$session"
printf '%s\n' "$session" | python3 /tmp/homekhelper-nodes-websocket-probe.py "$EXPECTED_STATUS"
REMOTE
    then
        ssh_vm "$source_root" "$source_port" 'python3 /tmp/homekhelper-nodes-websocket-probe.py --parse-diagnostics < /tmp/homekhelper-websocket-probe-diagnostics.jsonl' >&2 || true
        ssh_vm "$source_root" "$source_port" 'journalctl --no-pager -u homekhelperd -n 60 >&2'
        ssh_vm "$vm_b" "$port_b" 'journalctl --no-pager -u homekhelperd -n 60 >&2'
        ssh_vm "$source_root" "$source_port" 'printf "--- source nginx errors ---\\n"; tail -n 80 /var/log/nginx/error.log 2>/dev/null || true'
        ssh_vm "$vm_b" "$port_b" 'printf "--- destination nginx errors ---\\n"; tail -n 80 /var/log/nginx/error.log 2>/dev/null || true; printf "--- app WebSocket fixture ---\\n"; cat /tmp/homekhelper-proxy-echo.log 2>/dev/null || true'
        return 1
    fi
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

# Exercise browser app opening end to end: the redirect handoff still requires B local ACL, while
# signed direct proxy tickets carry A authorization across both HTTP and WebSocket requests. Private Nginx
# TLS origins cover Secure cookies, CSRF, HTTPS handoff POST and replay rejection.
post "$vm_b" "$port_b" publish_endpoint_to_peer '{"node_id":"node-a","resource":"app:mesh-open","endpoint":"https://192.168.251.2:9443/","latency_millis":1}' >/dev/null
enable_secure_browser_routing "$vm_a" "$port_a"
enable_secure_browser_routing "$vm_b" "$port_b"
start_node_proxy_upstream "$vm_b" "$port_b" node-b
start_node_proxy_upstream "$vm_c" "$port_c" node-c
set_cross_node_app_acl "$vm_b" "$port_b" deny
run_cross_node_app_open "$vm_a" "$port_a" 403
# The mesh source grant authorizes the signed ticket even while B's independent local ACL denies.
# The HTTP response and WS echo both carry Node B's label, proving the transports reached the
# same selected candidate while the destination ACL remains a deny.
run_cross_node_app_proxy "$vm_a" "$port_a" 200
run_cross_node_app_websocket "$vm_a" "$port_a" 101
# A source denial must still block both transports on the same selected B endpoint.
set_source_cross_node_app_acl "$vm_a" "$port_a" deny
run_cross_node_app_proxy "$vm_a" "$port_a" 403
run_cross_node_app_websocket "$vm_a" "$port_a" 403
set_source_cross_node_app_acl "$vm_a" "$port_a" allow
set_cross_node_app_acl "$vm_b" "$port_b" allow
run_cross_node_app_open "$vm_a" "$port_a" 303 true
run_cross_node_app_proxy "$vm_a" "$port_a" 200
run_cross_node_app_websocket "$vm_a" "$port_a" 101

# Balance distinct sessions across both eligible app providers, then prove affinity survives a
# latency reorder and daemon restart. With one existing session on B, least-assigned selection
# chooses C, then equal assignments use deterministic latency-aware tie breaking.
post "$vm_c" "$port_c" publish_endpoint_to_peer '{"node_id":"node-a","resource":"app:mesh-open","endpoint":"https://192.168.251.6:9443/","latency_millis":2}' >/dev/null
# The minimum RTT assertion uses controlled netem on node A's guest NICs only. The large spread
# is deliberate: B is the nearest candidate while C remains available as an alternate.
apply_guest_latency_netem "$vm_a" "$port_a" 5ms 150ms
assert_measured_minimum_route "$vm_a" "$port_a" node-b
run_cross_node_app_proxy "$vm_a" "$port_a" 200 node-b mesh-user-6

# Stop only B's guest HTTPS ingress. The source still has a fresh successful probe observation,
# so this request first selects B, sees a real connection refusal, then retries the other
# authorized node. No node-wide failure report or ACL change is used to trigger the reroute.
ssh_vm "$vm_b" "$port_b" 'systemctl stop nginx'
run_cross_node_app_proxy "$vm_a" "$port_a" 200 node-c mesh-user-6

# Restore B and explicitly measure it again. A new subject has no sticky affinity, so its next
# request proves a recovered, lower-RTT node is eligible for failback while the failed-over
# subject remains safely sticky on C.
ssh_vm "$vm_b" "$port_b" 'systemctl start nginx; for attempt in {1..20}; do if curl -fsS --connect-timeout 1 --max-time 2 --cacert /etc/homekhelper-three-ca.pem https://192.168.251.2:9443/api/v1/health >/dev/null; then exit 0; fi; sleep 0.25; done; journalctl --no-pager -u nginx -n 40 >&2; exit 1'
assert_measured_minimum_route "$vm_a" "$port_a" node-b
run_cross_node_app_proxy "$vm_a" "$port_a" 200 node-b mesh-user-7
clear_guest_latency_netem "$vm_a" "$port_a"

run_balanced_proxy_request "$vm_a" "$port_a" mesh-user-2 node-c
run_balanced_proxy_request "$vm_a" "$port_a" mesh-user-3 node-b
run_balanced_proxy_request "$vm_a" "$port_a" mesh-user-4 node-c
run_balanced_proxy_request "$vm_a" "$port_a" mesh-user-5 node-b
# Reorder the advertised latency while keeping both signed routes within the eligibility envelope.
post "$vm_b" "$port_b" publish_endpoint_to_peer '{"node_id":"node-a","resource":"app:mesh-open","endpoint":"https://192.168.251.2:9443/","latency_millis":20}' >/dev/null
post "$vm_c" "$port_c" publish_endpoint_to_peer '{"node_id":"node-a","resource":"app:mesh-open","endpoint":"https://192.168.251.6:9443/","latency_millis":1}' >/dev/null
run_balanced_proxy_request "$vm_a" "$port_a" mesh-user-3 node-b
ssh_vm "$vm_a" "$port_a" 'systemctl restart homekhelperd; for attempt in {1..30}; do if curl -fsS --connect-timeout 1 --max-time 2 http://127.0.0.1:9080/api/v1/health >/dev/null; then exit 0; fi; sleep 1; done; exit 1'
run_balanced_proxy_request "$vm_a" "$port_a" mesh-user-3 node-b
post "$vm_a" "$port_a" report_endpoint_failure '{"node_id":"node-b","resource":"app:mesh-open"}' | grep -q '"withdrawn":true'
run_balanced_proxy_request "$vm_a" "$port_a" mesh-user-3 node-c
disable_secure_browser_routing "$vm_a" "$port_a"
disable_secure_browser_routing "$vm_b" "$port_b"

# Mesh delivery and transitive endpoint discovery use real signed HTTPS transport. C advertises
# only to A; B must discover C's signed hint through A before it can select either route. B then
# measures both providers, selects the closest one, and fails over after withdrawing that hint.
# This is latency-aware route selection/failover, not blind round-robin traffic balancing.
post "$vm_c" "$port_c" publish_endpoint_to_peer '{"node_id":"node-a","resource":"app:shared","endpoint":"https://192.168.251.6:9443/","latency_millis":40}' >/dev/null
post "$vm_a" "$port_a" publish_endpoint_to_mesh '{"resource":"app:shared","endpoint":"https://192.168.251.1:9443/","latency_millis":8}' >/dev/null
discovery=$(post "$vm_b" "$port_b" discover_endpoints '{"resource":"app:shared"}')
# `advertisements_imported` counts new rows, not every valid advertisement returned. A's
# Event-driven automatic refresh may import C's row before this explicit discovery call.  A's row
# is also already local to B; only the final signed rows are stable here, not the count imported
# by this particular request.
printf '%s' "$discovery" | python3 -c 'import json,sys; result=json.load(sys.stdin); assert result["complete"] and result["peers_queried"]==2 and result["advertisements_imported"] in (0,1), result'
advertisements=$(post "$vm_b" "$port_b" list_endpoint_advertisements '{"resource":"app:shared"}')
printf '%s' "$advertisements" | python3 -c 'import json,sys; rows=json.load(sys.stdin); assert {row["node_id"] for row in rows}=={"node-a","node-c"}, rows'
measurements=$(post "$vm_b" "$port_b" measure_endpoint_latencies '{"resource":"app:shared"}')
printf '%s' "$measurements" | python3 -c 'import json,sys; rows=json.load(sys.stdin)["observations"]; assert len(rows)==2 and all(row["reachable"] for row in rows), rows'
selected=$(post "$vm_b" "$port_b" select_endpoint '{"resource":"app:shared"}')
selected_node=$(printf '%s' "$selected" | python3 -c 'import json,sys; result=json.load(sys.stdin); assert result["latency_source"]=="measured", result; print(result["node_id"])')
case "$selected_node" in
  node-a) failed_over_to=node-c ;;
  node-c) failed_over_to=node-a ;;
  *) echo "unexpected measured endpoint: $selected_node" >&2; exit 1 ;;
esac
post "$vm_b" "$port_b" report_endpoint_failure "{\"node_id\":\"$selected_node\",\"resource\":\"app:shared\"}" | grep -q '"withdrawn":true'
post "$vm_b" "$port_b" select_endpoint '{"resource":"app:shared"}' | grep -q "\"node_id\":\"$failed_over_to\""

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
if post "$vm_b" "$port_b" sync_policy_to_peer '{"node_id":"node-c","sequence":2}' >/dev/null 2>&1; then echo 'secondary unexpectedly became a policy authority' >&2; exit 1; fi
wait_for_policy_replication "$vm_b" "$port_b"
wait_for_policy_replication "$vm_c" "$port_c"

# Simulate primary loss after both secondaries have accepted its signed snapshot. The existing
# ACL remains enforced while ordinary policy writes and local authority promotion fail closed.
ssh_vm "$vm_a" "$port_a" 'systemctl stop homekhelperd.service'
run_acl_fixture "$vm_b" "$port_b" secondary-fail-closed
run_acl_fixture "$vm_c" "$port_c" secondary-fail-closed
ssh_vm "$vm_a" "$port_a" 'systemctl start homekhelperd.service'
for _ in $(seq 1 20); do
    if ssh_vm "$vm_a" "$port_a" 'curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null' 2>/dev/null; then
        break
    fi
    sleep 1
done
ssh_vm "$vm_a" "$port_a" 'curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null'

check_node_primary() {
    local root=$1 port=$2 expected=$3
    local status
    status=$(post "$root" "$port" status '{}')
    printf '%s' "$status" | python3 -c '
import json,sys
status=json.load(sys.stdin)
assert status["configuration"]["master_node_id"] == sys.argv[1], status
' "$expected"
}

# First make C reject only preparation. B's stale same-epoch prepare must be replaceable on retry,
# and A must stay primary until all active members unanimously acknowledge.
ssh_vm "$vm_c" "$port_c" 'bash -s' <<'REMOTE'
set -euo pipefail
config=/etc/nginx/sites-available/homekhelper-three
backup=/tmp/homekhelper-three-before-handover
cp -- "$config" "$backup"
python3 - "$config" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text()
needle = "    location / {"
assert source.count(needle) == 1, "expected one general HTTPS proxy location"
failure = (
    "    location = /api/v1/plugins/nodes.core/operations/prepare_graceful_handover {\n"
    "        return 503;\n"
    "    }\n"
)
path.write_text(source.replace(needle, failure + needle, 1))
PY
nginx -t
systemctl reload nginx
REMOTE

prepare_retry=$(post "$vm_a" "$port_a" start_graceful_handover '{"replacement_primary_id":"node-b"}')
printf '%s' "$prepare_retry" | python3 -c '
import json,sys
result=json.load(sys.stdin)
assert result["committed"] is False, result
assert result["old_primary_still_active"] is True, result
assert result["phase"] == "preparing", result
assert result["received_acks"] < result["required_remote_members"], result
'
check_node_primary "$vm_a" "$port_a" node-a
check_node_primary "$vm_b" "$port_b" node-a
check_node_primary "$vm_c" "$port_c" node-a
ssh_vm "$vm_c" "$port_c" 'bash -s' <<'REMOTE'
set -euo pipefail
config=/etc/nginx/sites-available/homekhelper-three
backup=/tmp/homekhelper-three-before-handover
test -f "$backup"
cp -- "$backup" "$config"
rm -f -- "$backup"
nginx -t
systemctl reload nginx
REMOTE

# Next C rejects only the commit. Preparation succeeds, A demotes before delivery, B accepts the
# signed commit, and C remains fail-closed until B repairs propagation. This proves online
# handover/recovery, not crash failover or an election without durable fencing.
ssh_vm "$vm_c" "$port_c" 'bash -s' <<'REMOTE'
set -euo pipefail
config=/etc/nginx/sites-available/homekhelper-three
backup=/tmp/homekhelper-three-before-handover
cp -- "$config" "$backup"
python3 - "$config" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text()
needle = "    location / {"
assert source.count(needle) == 1, "expected one general HTTPS proxy location"
failure = (
    "    location = /api/v1/plugins/nodes.core/operations/commit_graceful_handover {\n"
    "        return 503;\n"
    "    }\n"
)
path.write_text(source.replace(needle, failure + needle, 1))
PY
nginx -t
systemctl reload nginx
REMOTE

handover=$(post "$vm_a" "$port_a" start_graceful_handover '{"replacement_primary_id":"node-b"}')
printf '%s' "$handover" | python3 -c '
import json,sys
result=json.load(sys.stdin)
assert result["committed"] is True, result
assert result["complete"] is False, result
assert result["phase"] == "repair_required", result
peers={row["node_id"]:row for row in result["results"]}
assert peers["node-b"]["committed"] is True, peers
assert peers["node-c"]["committed"] is False, peers
'

check_node_primary "$vm_a" "$port_a" node-b
check_node_primary "$vm_b" "$port_b" node-b
check_node_primary "$vm_c" "$port_c" node-a

# The prepared peer C has no signed commit and cannot promote or repair itself. The new primary B
# can retry the certificate after the transport is restored; this proves repair does not depend on
# the old primary remaining the active in-memory process after its commit was made durable.
if post "$vm_c" "$port_c" repair_graceful_handover '{}' >/dev/null 2>&1; then
    echo 'a merely prepared secondary unexpectedly repaired or promoted the handover' >&2
    exit 1
fi
post "$vm_b" "$port_b" repair_graceful_handover '{}' | python3 -c '
import json,sys
result=json.load(sys.stdin)
assert result["complete"] is False, result
assert any(row["node_id"] == "node-c" and row["committed"] is False for row in result["results"]), result
'

ssh_vm "$vm_c" "$port_c" 'bash -s' <<'REMOTE'
set -euo pipefail
config=/etc/nginx/sites-available/homekhelper-three
backup=/tmp/homekhelper-three-before-handover
test -f "$backup"
cp -- "$backup" "$config"
rm -f -- "$backup"
nginx -t
systemctl reload nginx
REMOTE

repair=$(post "$vm_b" "$port_b" repair_graceful_handover '{}')
printf '%s' "$repair" | python3 -c 'import json,sys; result=json.load(sys.stdin); assert result["complete"] is True, result'
post "$vm_b" "$port_b" sync_policy_to_secondaries '{}' | python3 -c 'import json,sys; result=json.load(sys.stdin); assert result["complete"] is True, result'
if post "$vm_a" "$port_a" sync_policy_to_secondaries '{}' >/dev/null 2>&1; then
    echo 'the previous primary unexpectedly retained policy authority after handover' >&2
    exit 1
fi
check_node_primary "$vm_a" "$port_a" node-b
check_node_primary "$vm_b" "$port_b" node-b
check_node_primary "$vm_c" "$port_c" node-b
run_acl_fixture "$vm_a" "$port_a" secondary-after-handover
run_acl_fixture "$vm_c" "$port_c" secondary-after-handover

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

printf '%s\n' 'Three-node isolated mesh/primary-secondary, unanimous online handover and repair, HTTP+WebSocket ACLs, guest-netem minimum-RTT selection, real app-proxy transport failover/recovery, private DNS/proxy intent, and Btrfs-volume isolation gate passed.'
