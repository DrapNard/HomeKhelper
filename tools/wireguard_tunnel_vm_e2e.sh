#!/usr/bin/env bash
# Create two disposable, loopback-only Debian VMs and prove that the HomeKhelper WireGuard
# provider creates a working encrypted tunnel between them.  The guest-only 192.168.250.0/24
# link is a QEMU socket network: no host route, bridge, firewall or external network is touched.
#
# This is deliberately opt-in because it downloads two Debian cloud images when their VM roots
# do not exist and builds/installs HomeKhelper twice.
set -euo pipefail

: "${HOMEKHELPER_WIREGUARD_TUNNEL_PROVISION:?set to 1 to provision two disposable tunnel VMs}"
[[ $HOMEKHELPER_WIREGUARD_TUNNEL_PROVISION == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_WIREGUARD_TUNNEL_PROVISION must be 1' >&2
  exit 2
}

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly run_id="${HOMEKHELPER_WIREGUARD_TUNNEL_RUN_ID:-$$}"
readonly vm_a_root="${HOMEKHELPER_WIREGUARD_TUNNEL_VM_A_ROOT:-/tmp/homekhelper-wg-tunnel-a-$run_id}"
readonly vm_b_root="${HOMEKHELPER_WIREGUARD_TUNNEL_VM_B_ROOT:-/tmp/homekhelper-wg-tunnel-b-$run_id}"
readonly vm_a_port="${HOMEKHELPER_WIREGUARD_TUNNEL_VM_A_SSH_PORT:-2231}"
readonly vm_b_port="${HOMEKHELPER_WIREGUARD_TUNNEL_VM_B_SSH_PORT:-2232}"
readonly lan_port="${HOMEKHELPER_WIREGUARD_TUNNEL_LAN_PORT:-25250}"
readonly administrator_password=$(openssl rand -base64 24 | tr -d '\n')
readonly diagnostics_directory="${HOMEKHELPER_WIREGUARD_TUNNEL_DIAGNOSTICS:-}"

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
}
finish() {
  local status=$?
  if (( status != 0 )) && [[ -n $diagnostics_directory ]]; then
    install --directory --mode 0700 "$diagnostics_directory"
    for spec in "a:$vm_a_root:$vm_a_port" "b:$vm_b_root:$vm_b_port"; do
      IFS=: read -r label root port <<< "$spec"
      if [[ -f $root/known_hosts && -f $root/id_ed25519 ]]; then
        ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=yes \
          -o UserKnownHostsFile="$root/known_hosts" -i "$root/id_ed25519" -p "$port" \
          root@127.0.0.1 \
          'journalctl --no-pager -u homekhelperd.service -n 80; systemctl --no-pager --full status homekhelperd.service | tail -n 30' \
          > "$diagnostics_directory/node-$label.log" 2>&1 || true
      fi
    done
  fi
  cleanup
  exit "$status"
}
trap finish EXIT

[[ ! -e $vm_a_root && ! -e $vm_b_root ]] || {
  printf '%s\n' 'refusing to reuse a tunnel test VM root; choose new roots or remove the old disposable VMs' >&2
  exit 2
}

provision() {
  local vm_root=$1 vm_name=$2 ssh_port=$3 mode=$4 address=$5 mac=$6
  HOMEKHELPER_PROVISION_VM=1 \
    HOMEKHELPER_VM_ROOT="$vm_root" \
    HOMEKHELPER_VM_NAME="$vm_name" \
    HOMEKHELPER_VM_HOSTNAME="$vm_name" \
    HOMEKHELPER_VM_SSH_PORT="$ssh_port" \
    HOMEKHELPER_VM_LAN_MODE="$mode" \
    HOMEKHELPER_VM_LAN_PORT="$lan_port" \
    HOMEKHELPER_VM_LAN_ADDRESS="$address" \
    HOMEKHELPER_VM_LAN_MAC="$mac" \
    "$root_directory/tools/provision_debian13_vm.sh"
}

ssh_vm() {
  local vm_root=$1 ssh_port=$2
  shift 2
  ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" -p "$ssh_port" \
    root@127.0.0.1 "$@"
}

install_vm() {
  local vm_root=$1 ssh_port=$2
  HOMEKHELPER_VM_ROOT="$vm_root" HOMEKHELPER_VM_SSH_PORT="$ssh_port" \
    "$root_directory/tools/install_vm_e2e.sh"
}

bootstrap_and_enable() {
  local vm_root=$1 ssh_port=$2
  local payload
  printf 'Bootstrapping WireGuard tunnel guest on SSH port %s...\n' "$ssh_port"
  payload=$(python3 - "$administrator_password" <<'PY'
import json
import sys
print(json.dumps({"username": "tunnel-admin", "display_name": "Tunnel Administrator", "password": sys.argv[1]}))
PY
)
  ssh_vm "$vm_root" "$ssh_port" "PAYLOAD=$(printf '%q' "$payload") bash -s" <<'REMOTE'
set -Eeuo pipefail
trap 'status=$?; printf "WireGuard guest bootstrap failed at line %s (status %s)\\n" "$LINENO" "$status" >&2; journalctl --no-pager -u homekhelperd.service -n 80 >&2 || true; exit "$status"' ERR
install --directory --mode 0755 /etc/systemd/system/homekhelperd.service.d
printf '[Service]\nEnvironment=HOMEKHELPER_WIREGUARD_RUNTIME=true\n' \
  > /etc/systemd/system/homekhelperd.service.d/wireguard-tunnel-e2e.conf
export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet wireguard-tools iputils-ping
systemctl daemon-reload
systemctl restart homekhelperd.service
for attempt in 1 2 3 4 5; do
  curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
  [ "$attempt" != 5 ] || { echo 'daemon did not become ready' >&2; exit 1; }
  sleep 1
done
curl --fail --silent --show-error --header 'content-type: application/json' \
  --data "$PAYLOAD" http://127.0.0.1:9080/api/v1/auth/bootstrap >/dev/null
REMOTE
}

create_key() {
  local vm_root=$1 ssh_port=$2 interface=$3
  ssh_vm "$vm_root" "$ssh_port" "bash -s -- '$interface'" <<'REMOTE'
set -euo pipefail
interface=$1
private_key=$(wg genkey)
public_key=$(printf '%s' "$private_key" | wg pubkey)
printf '%s' "$private_key" | runuser -u homekhelper -- /usr/bin/homectl secret put vpn.wireguard \
  "vpn.wireguard.${interface}.private-key" --state-path /var/lib/homekhelper/homekhelper.db >/dev/null
printf '%s\n' "$public_key"
REMOTE
}

apply_plan() {
  local vm_root=$1 ssh_port=$2 address=$3 endpoint=$4 peer_key=$5
  local plan
  plan=$(python3 - "$address" "$endpoint" "$peer_key" <<'PY'
import json
import sys
address, endpoint, peer_key = sys.argv[1:]
print(json.dumps({
    "name": "wg-tunnel", "addresses": [address], "listen_port": 51820,
    "private_key_secret_key": "vpn.wireguard.wg-tunnel.private-key",
    "peers": [{"id": "remote", "public_key": peer_key, "allowed_ips": [
        "10.253.0.1/32" if address.startswith("10.253.0.2") else "10.253.0.2/32"
    ], "endpoint": endpoint or None}],
}))
PY
)
  ssh_vm "$vm_root" "$ssh_port" "PLAN=$(printf '%q' "$plan") PASSWORD=$(printf '%q' "$administrator_password") bash -s" <<'REMOTE'
set -euo pipefail
jar=$(mktemp)
trap 'rm -f -- "$jar"' EXIT
login=$(curl --fail --silent --show-error --cookie-jar "$jar" --header 'content-type: application/json' \
  --data "$(python3 - "$PASSWORD" <<'PY'
import json
import sys
print(json.dumps({"username": "tunnel-admin", "password": sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
elevation_challenge=$(curl --fail --silent --show-error --cookie "$jar" \
  --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
  --data "$(python3 - "$PASSWORD" <<'PY'
import json
import sys
print(json.dumps({"password": sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/host-access-token/challenge)
elevation_token=$(printf '%s' "$elevation_challenge" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token", ""))')
[[ -n $elevation_token ]] || {
  printf '%s\n' 'WireGuard administrator step-up did not issue an elevation token' >&2
  exit 1
}
post() {
  local operation=$1 body=$2 response status endpoint
  endpoint="/api/v1/plugins/$operation"
  response=$(curl --config <(printf 'header = "x-homekhelper-host-access-token: %s"\n' "$elevation_token") \
    --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "$body" \
    --write-out $'\n__HOMEKHELPER_HTTP_STATUS__%{http_code}' \
    "http://127.0.0.1:9080/api/v1/plugins/$operation") || {
      printf 'WireGuard POST %s failed before an HTTP response\n' "$endpoint" >&2
      return 1
    }
  status=${response##*$'\n__HOMEKHELPER_HTTP_STATUS__'}
  body=${response%$'\n__HOMEKHELPER_HTTP_STATUS__'*}
  if [[ ! $status =~ ^2[0-9][0-9]$ ]]; then
    printf 'WireGuard POST %s returned HTTP %s; response body (max 2048 bytes): ' \
      "$endpoint" "$status" >&2
    printf '%s' "$body" | head -c 2048 >&2
    printf '\n' >&2
    return 1
  fi
  printf '%s' "$body"
}
post 'vpn.wireguard/operations/upsert_plan' "$PLAN" >/dev/null
post 'vpn.wireguard/operations/apply_plan' '{"name":"wg-tunnel"}' | grep --quiet '"applied":"wg-tunnel"'
REMOTE
}

printf '%s\n' 'Provisioning isolated WireGuard tunnel VMs...'
provision "$vm_a_root" "homekhelper-wg-tunnel-a" "$vm_a_port" listen 192.168.250.1/24 52:54:00:25:00:01
provision "$vm_b_root" "homekhelper-wg-tunnel-b" "$vm_b_port" connect 192.168.250.2/24 52:54:00:25:00:02
install_vm "$vm_a_root" "$vm_a_port"
install_vm "$vm_b_root" "$vm_b_port"
bootstrap_and_enable "$vm_a_root" "$vm_a_port"
bootstrap_and_enable "$vm_b_root" "$vm_b_port"

key_a=$(create_key "$vm_a_root" "$vm_a_port" wg-tunnel)
key_b=$(create_key "$vm_b_root" "$vm_b_port" wg-tunnel)
[[ $key_a =~ ^[A-Za-z0-9+/]{43}=$ && $key_b =~ ^[A-Za-z0-9+/]{43}=$ ]] || {
  printf '%s\n' 'WireGuard key generation returned an invalid public key' >&2
  exit 1
}

# Apply the listener first. The second plan uses the private QEMU-only address as its endpoint.
apply_plan "$vm_a_root" "$vm_a_port" 10.253.0.1/24 '' "$key_b"
apply_plan "$vm_b_root" "$vm_b_port" 10.253.0.2/24 192.168.250.1:51820 "$key_a"

ssh_vm "$vm_b_root" "$vm_b_port" \
  'ping -c 3 -W 2 10.253.0.1 >/dev/null && wg show wg-tunnel latest-handshakes | awk "{ if (\$2 > 0) ok=1 } END { exit !ok }"'
ssh_vm "$vm_a_root" "$vm_a_port" \
  'ping -c 3 -W 2 10.253.0.2 >/dev/null && wg show wg-tunnel latest-handshakes | awk "{ if (\$2 > 0) ok=1 } END { exit !ok }"'

printf '%s\n' 'WireGuard two-VM tunnel integration test passed.'
