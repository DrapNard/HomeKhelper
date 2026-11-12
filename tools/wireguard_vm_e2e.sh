#!/usr/bin/env bash
# Exercise WireGuard plan persistence and the daemon-to-helper apply path in the disposable VM.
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
readonly override_file="$override_directory/wireguard-e2e.conf"
jar=''
cleanup() {
  /usr/sbin/ip link delete dev wg-e2e 2>/dev/null || true
  sed -i '/^wg-e2e$/d' /var/lib/homekhelper-privileged/wireguard-interfaces 2>/dev/null || true
  rm -f -- /var/lib/homekhelper/secrets/vpn.wireguard/vpn.wireguard.wg-e2e.private-key.secret
  rmdir /var/lib/homekhelper/secrets/vpn.wireguard 2>/dev/null || true
  if [ -n "$jar" ]; then
    rm -f -- "$jar"
  fi
  rm -f -- "$override_file"
  rmdir "$override_directory" 2>/dev/null || true
  systemctl daemon-reload
  systemctl restart homekhelperd.service || true
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet wireguard-tools
install --directory --mode 0755 "$override_directory"
printf '[Service]\nEnvironment=HOMEKHELPER_WIREGUARD_RUNTIME=true\n' > "$override_file"
systemctl daemon-reload
systemctl restart homekhelperd.service
systemctl is-active --quiet homekhelperd.service
for attempt in 1 2 3 4 5; do
  curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
  if [ "$attempt" = 5 ]; then
    echo 'HomeKhelper did not become ready after enabling WireGuard' >&2
    exit 1
  fi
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
printf '%s' "$plugins" | grep --quiet 'vpn.wireguard'
post 'vpn.wireguard/operations/upsert_plan' \
  '{"name":"wg-e2e","addresses":["10.77.0.1/24"],"listen_port":51820,"private_key_secret_key":"vpn.wireguard.wg-e2e.private-key","peers":[{"id":"client","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["10.77.0.2/32"],"endpoint":null}]}' \
  | grep --quiet 'wg-e2e'
post 'vpn.wireguard/operations/list_plans' '{}' | grep --quiet 'vpn.wireguard.wg-e2e.private-key'
post 'vpn.wireguard/operations/private_key_ready' '{"name":"wg-e2e"}' \
  | grep --quiet '"ready":false'
private_key=$(wg genkey)
printf '%s' "$private_key" | runuser -u homekhelper -- /usr/bin/homectl secret put vpn.wireguard \
  vpn.wireguard.wg-e2e.private-key --state-path /var/lib/homekhelper/homekhelper.db >/dev/null
post 'vpn.wireguard/operations/private_key_ready' '{"name":"wg-e2e"}' \
  | grep --quiet '"ready":true'
post 'vpn.wireguard/operations/apply_plan' '{"name":"wg-e2e"}' \
  | grep --quiet '"applied":"wg-e2e"'
/usr/bin/wg show wg-e2e >/dev/null
/usr/sbin/ip -brief address show dev wg-e2e | grep --quiet '10.77.0.1/24'

# Re-applying a changed desired plan updates the interface only because the helper recorded this
# exact interface as its own. This exercises the daemon, SecretStore, typed socket protocol and
# in-memory rollback-capable helper path together.
post 'vpn.wireguard/operations/upsert_plan' \
  '{"name":"wg-e2e","addresses":["10.77.1.1/24"],"listen_port":51821,"private_key_secret_key":"vpn.wireguard.wg-e2e.private-key","peers":[{"id":"client","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["10.77.1.2/32"],"endpoint":null}]}' \
  | grep --quiet '10.77.1.1/24'
post 'vpn.wireguard/operations/apply_plan' '{"name":"wg-e2e"}' \
  | grep --quiet '"applied":"wg-e2e"'
/usr/sbin/ip -brief address show dev wg-e2e | grep --quiet '10.77.1.1/24'
if /usr/sbin/ip -brief address show dev wg-e2e | grep --quiet '10.77.0.1/24'; then
  echo 'WireGuard plan update left the old address behind' >&2
  exit 1
fi
test "$(/usr/bin/wg show wg-e2e listen-port)" = 51821
/usr/sbin/ip route show 10.77.1.2/32 dev wg-e2e | grep --quiet '10.77.1.2'

# A live interface can be stopped only through the typed helper path; the plan remains available
# for a later explicit re-apply.
post 'vpn.wireguard/operations/stop_interface' '{"name":"wg-e2e"}' \
  | grep --quiet '"stopped":"wg-e2e"'
if /usr/bin/wg show wg-e2e >/dev/null 2>&1; then
  echo 'WireGuard interface remained after typed stop request' >&2
  exit 1
fi
post 'vpn.wireguard/operations/list_plans' '{}' | grep --quiet '"name":"wg-e2e"'

test ! -e /etc/wireguard/wg-e2e.conf
REMOTE

printf '%s\n' 'WireGuard plan VM integration test passed.'
