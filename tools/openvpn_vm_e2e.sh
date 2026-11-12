#!/usr/bin/env bash
# Exercise the typed OpenVPN server path in the disposable Debian VM.  The server binds only to
# the VM loopback address, uses an ephemeral local CA, and removes all runtime credentials on
# exit.  It never changes a host route, listener, filesystem, or disk.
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

readonly id='vm-openvpn'
readonly port='21194'
readonly override_directory='/etc/systemd/system/homekhelperd.service.d'
readonly override_file="$override_directory/openvpn-e2e.conf"
readonly runtime="/run/homekhelper/openvpn/$id"
readonly secret_root='/var/lib/homekhelper/secrets/vpn.openvpn'
test_root=$(mktemp -d)
jar=''

cleanup() {
  /usr/bin/systemctl stop "homekhelper-openvpn@${id}.service" 2>/dev/null || true
  rm -rf -- "$runtime" "$test_root"
  rm -f -- "$override_file"
  rmdir "$override_directory" 2>/dev/null || true
  rm -f -- "$secret_root"/vpn.openvpn."$id".*.secret
  rmdir "$secret_root" 2>/dev/null || true
  if [ -n "$jar" ]; then rm -f -- "$jar"; fi
  /usr/bin/systemctl daemon-reload
  /usr/bin/systemctl restart homekhelperd.service || true
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet openvpn openssl
test -c /dev/net/tun
install --directory --mode 0755 "$override_directory"
printf '[Service]\nEnvironment=HOMEKHELPER_OPENVPN_MANAGEMENT_SOCKET=/run/homekhelper/openvpn/%s/management.sock\n' "$id" > "$override_file"
systemctl daemon-reload
systemctl restart homekhelperd.service
for attempt in 1 2 3 4 5; do
  curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
  [ "$attempt" != 5 ] || { echo 'HomeKhelper did not become ready after enabling OpenVPN' >&2; exit 1; }
  sleep 1
done

# A tiny throw-away CA is sufficient for OpenVPN's cryptographic configuration validation. The
# private keys remain in the temporary directory until they are passed once to SecretStore.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=HomeKhelper VM CA' \
  -keyout "$test_root/ca.key" -out "$test_root/ca.crt" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj '/CN=HomeKhelper VM Server' \
  -keyout "$test_root/server.key" -out "$test_root/server.csr" >/dev/null 2>&1
openssl x509 -req -days 1 -in "$test_root/server.csr" -CA "$test_root/ca.crt" \
  -CAkey "$test_root/ca.key" -CAcreateserial -out "$test_root/server.crt" >/dev/null 2>&1

put_secret() {
  runuser -u homekhelper -- /usr/bin/homectl secret put vpn.openvpn "$1" \
    --state-path /var/lib/homekhelper/homekhelper.db < "$2" >/dev/null
}
put_secret "vpn.openvpn.${id}.ca" "$test_root/ca.crt"
put_secret "vpn.openvpn.${id}.certificate" "$test_root/server.crt"
put_secret "vpn.openvpn.${id}.private-key" "$test_root/server.key"

jar=$(mktemp)
login=$(curl --fail --silent --show-error --cookie-jar "$jar" \
  --header 'content-type: application/json' \
  --data "{\"username\":\"integration-admin\",\"password\":\"${HOMEKHELPER_VM_ADMIN_PASSWORD}\"}" \
  http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
test -n "$csrf"
elevation_challenge=$(curl --fail --silent --show-error --cookie "$jar" \
  --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
  --data "$(python3 - "$HOMEKHELPER_VM_ADMIN_PASSWORD" <<'PY'
import json
import sys
print(json.dumps({"password": sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/host-access-token/challenge)
elevation_token=$(printf '%s' "$elevation_challenge" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token", ""))')
[[ -n $elevation_token ]] || {
  echo 'OpenVPN administrator step-up did not issue an elevation token' >&2
  exit 1
}
post() {
  curl --fail --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "$2" \
    "http://127.0.0.1:9080/api/v1/plugins/$1"
}
elevated_post() {
  local operation=$1 body=$2 response http_status response_body endpoint
  endpoint="/api/v1/plugins/$operation"
  response=$(curl --config <(printf 'header = "x-homekhelper-host-access-token: %s\n' "$elevation_token") \
    --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "$body" \
    --write-out $'\n__HOMEKHELPER_HTTP_STATUS__%{http_code}' \
    "http://127.0.0.1:9080/api/v1/plugins/$operation") || {
      printf 'OpenVPN POST %s failed before an HTTP response\n' "$endpoint" >&2
      return 1
    }
  http_status=${response##*$'\n__HOMEKHELPER_HTTP_STATUS__'}
  response_body=${response%$'\n__HOMEKHELPER_HTTP_STATUS__'*}
  if [[ ! $http_status =~ ^2[0-9][0-9]$ ]]; then
    printf 'OpenVPN POST %s returned HTTP %s; response body (max 2048 bytes): ' \
      "$endpoint" "$http_status" >&2
    printf '%s' "$response_body" | head -c 2048 >&2
    printf '\n' >&2
    return 1
  fi
  printf '%s' "$response_body"
}

plugins=$(curl --fail --silent --show-error --cookie "$jar" http://127.0.0.1:9080/api/v1/plugins)
printf '%s' "$plugins" | grep --quiet 'vpn.openvpn'
post 'vpn.openvpn/operations/upsert_server_plan' "{\"id\":\"$id\",\"bind_address\":\"127.0.0.1\",\"port\":$port,\"network\":\"10.241.0.0/24\",\"ca_secret_key\":\"vpn.openvpn.${id}.ca\",\"certificate_secret_key\":\"vpn.openvpn.${id}.certificate\",\"private_key_secret_key\":\"vpn.openvpn.${id}.private-key\"}" >/dev/null
elevated_post 'vpn.openvpn/operations/apply_server_plan' "{\"id\":\"$id\"}" | grep --quiet '"applied":true'
systemctl is-active --quiet "homekhelper-openvpn@${id}.service"
for attempt in 1 2 3 4 5; do
  ss --udp --numeric --listening | grep --quiet ":${port}" && break
  [ "$attempt" != 5 ] || { echo 'OpenVPN did not bind its loopback UDP port' >&2; exit 1; }
  sleep 1
done
# The helper-owned runtime parent is deliberately group-owned by `homekhelper` so the daemon can
# reach its management socket, but 0600 keeps credential contents readable only by root.
test "$(stat --format '%a %U' "$runtime/server.key")" = '600 root'
test ! -e /etc/openvpn/${id}.conf

# A malformed replacement must fail crypto validation before it replaces the active runtime or
# interrupts the loopback-only VPN. This verifies the helper's staged rollback boundary.
cp -- "$runtime/server.key" "$test_root/active.key"
printf '%s\n' 'not a PEM private key' > "$test_root/invalid.key"
put_secret "vpn.openvpn.${id}.private-key" "$test_root/invalid.key"
if elevated_post 'vpn.openvpn/operations/apply_server_plan' "{\"id\":\"$id\"}" >/dev/null 2>&1; then
  echo 'OpenVPN helper accepted invalid replacement credentials' >&2
  exit 1
fi
cmp -- "$test_root/active.key" "$runtime/server.key"
systemctl is-active --quiet "homekhelper-openvpn@${id}.service"

stop_started=$(date +%s)
elevated_post 'vpn.openvpn/operations/stop_server' "{\"id\":\"$id\"}" | grep --quiet '"stopped":true'
stop_elapsed=$(( $(date +%s) - stop_started ))
test "$stop_elapsed" -lt 20 || {
  echo "OpenVPN shutdown exceeded its bounded stop window (${stop_elapsed}s)" >&2
  exit 1
}
if systemctl is-active --quiet "homekhelper-openvpn@${id}.service"; then
  echo 'OpenVPN service remained active after typed stop' >&2
  exit 1
fi
test ! -e "$runtime"
if ip link show dev tun0 >/dev/null 2>&1; then
  echo 'OpenVPN left its transient TUN device behind after stop' >&2
  exit 1
fi
REMOTE

printf '%s\n' 'OpenVPN VM integration test passed.'
