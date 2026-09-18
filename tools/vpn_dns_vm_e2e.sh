#!/usr/bin/env bash
# Exercise provider-neutral VPN DNS intent on the disposable loopback-only Debian VM. It never
# applies resolver configuration, creates a tunnel, or opens a network listener.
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

systemctl is-active --quiet homekhelperd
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
printf '%s' "$plugins" | grep --quiet 'vpn.dns'
post 'vpn.dns/operations/upsert' \
  '{"id":"vm-private","domain":"vm.home.example.test","resolvers":["100.64.0.53"],"transport":"tailnet"}' \
  | grep --quiet 'vm-private'
post 'vpn.dns/operations/list' '{}' | grep --quiet 'vm-private'

# Invalid DNS intent must fail before it is persisted or a provider could see it.
if post 'vpn.dns/operations/upsert' \
  '{"id":"unsafe","domain":".example.test","resolvers":["0.0.0.0"],"transport":"any"}' \
  >/dev/null 2>&1; then
  echo 'unsafe VPN DNS assignment was accepted' >&2
  exit 1
fi
if post 'vpn.dns/operations/upsert' \
  '{"id":"duplicate","domain":"duplicate.home.example.test","resolvers":["100.64.0.53","100.64.0.54","100.64.0.53"],"transport":"wireguard"}' \
  >/dev/null 2>&1; then
  echo 'duplicate VPN DNS resolvers were accepted' >&2
  exit 1
fi
REMOTE

printf '%s\n' 'VPN DNS VM integration test passed.'
