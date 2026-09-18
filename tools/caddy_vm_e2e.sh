#!/usr/bin/env bash
# Exercise the opt-in Caddy provider on the disposable loopback-only Debian VM. This script never
# opens a host port, edits a host configuration, or touches a host disk.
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

test -x /usr/bin/caddy
test -S /run/homekhelper/privileged.sock
systemctl is-active --quiet homekhelperd
systemctl is-active --quiet caddy
grep -Fqx 'import /etc/caddy/Caddyfile.d/homekhelper.caddy' /etc/caddy/Caddyfile

jar=$(mktemp)
cleanup() {
  rm -f -- "$jar"
}
trap cleanup EXIT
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
printf '%s' "$plugins" | grep --quiet 'vpn.reverse-proxy.caddy'
post 'vpn.reverse-proxy/operations/upsert' \
  '{"id":"vm-caddy","app_id":"test-app","hostname":"vm-caddy.example.test","bind_address":"127.0.0.1","upstream_port":9080,"mode":"vpn_only"}' >/dev/null
post 'vpn.reverse-proxy.caddy/operations/apply' '{}' >/dev/null
grep --fixed-strings --quiet 'vm-caddy.example.test' /etc/caddy/Caddyfile.d/homekhelper.caddy
grep --fixed-strings --quiet 'tls internal' /etc/caddy/Caddyfile.d/homekhelper.caddy
test "$(stat --format=%a /etc/caddy/Caddyfile.d/homekhelper.caddy)" = 644
systemctl is-active --quiet caddy

# A prior restrictive helper service umask must not leave an unchanged include unreadable to the
# Caddy service. Re-applying identical desired state repairs only its mode; no new publication is
# needed for recovery.
chmod 600 /etc/caddy/Caddyfile.d/homekhelper.caddy
post 'vpn.reverse-proxy.caddy/operations/apply' '{}' >/dev/null
test "$(stat --format=%a /etc/caddy/Caddyfile.d/homekhelper.caddy)" = 644
systemctl is-active --quiet caddy
REMOTE

printf '%s\n' 'Caddy VM integration test passed.'
