#!/usr/bin/env bash
# Verify that contextual ACLs use the real TCP peer, never a caller-supplied header.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"

# Keep the administrator password out of the remote command source and process arguments.
readonly admin_password_base64=$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    'bash -s' <<REMOTE
set -euo pipefail

admin_password=\$(printf '%s' '$admin_password_base64' | base64 --decode)
admin_jar=\$(mktemp)
user_jar=\$(mktemp)
readonly username='policy-context-e2e'
readonly spoof_rule='policy-context-spoof'
readonly local_rule='policy-context-local'
csrf=''
cleanup() {
  if [ -n "\$csrf" ]; then
    for rule in "\$spoof_rule" "\$local_rule"; do
      curl -q --silent --output /dev/null --cookie "\$admin_jar" \
        --header "x-csrf-token: \$csrf" --header 'content-type: application/json' \
        --request DELETE "http://127.0.0.1:9080/api/v1/policy/rules/\$rule" || true
    done
    curl -q --silent --output /dev/null --cookie "\$admin_jar" \
      --header "x-csrf-token: \$csrf" --request DELETE \
      "http://127.0.0.1:9080/api/v1/users/\$username" || true
  fi
  rm -f -- "\$admin_jar" "\$user_jar"
}
trap cleanup EXIT

login_payload=\$(printf '%s' "\$admin_password" | python3 -c \
  'import json, sys; print(json.dumps({"username": "integration-admin", "password": sys.stdin.read()}))')
login=\$(curl --fail --silent --cookie-jar "\$admin_jar" \
  --header 'content-type: application/json' --data "\$login_payload" \
  http://127.0.0.1:9080/api/v1/auth/login)
csrf=\$(printf '%s' "\$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
test -n "\$csrf"

user_password=\$(openssl rand -hex 24)
create_payload=\$(printf '{"username":"%s","display_name":"Policy Context E2E","password":"%s","administrator":false}' \
  "\$username" "\$user_password")
curl --fail --silent --output /dev/null --cookie "\$admin_jar" \
  --header "x-csrf-token: \$csrf" --header 'content-type: application/json' \
  --data "\$create_payload" \
  http://127.0.0.1:9080/api/v1/users

spoof_rule_payload=\$(printf '{"id":"%s","priority":50,"subject":{"context":{"key":"source_ip","value":"198.51.100.99"}},"resource":"audit","action":"audit.view","effect":"allow"}' "\$spoof_rule")
curl --fail --silent --output /dev/null --cookie "\$admin_jar" \
  --header "x-csrf-token: \$csrf" --header 'content-type: application/json' \
  --data "\$spoof_rule_payload" \
  http://127.0.0.1:9080/api/v1/policy/rules

user_login_payload=\$(printf '{"username":"%s","password":"%s"}' "\$username" "\$user_password")
user_login=\$(curl --fail --silent --cookie-jar "\$user_jar" \
  --header 'content-type: application/json' --data "\$user_login_payload" \
  http://127.0.0.1:9080/api/v1/auth/login)
test -n "\$user_login"

# The client can provide the internal-looking header, but middleware replaces it with the real
# loopback peer. The spoof-only ACL therefore cannot grant this unprivileged account access.
spoof_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --cookie "\$user_jar" \
  --header 'x-homekhelper-trusted-source-ip: 198.51.100.99' http://127.0.0.1:9080/api/v1/audit)
test "\$spoof_status" = 403

local_rule_payload=\$(printf '{"id":"%s","priority":50,"subject":{"context":{"key":"source_ip","value":"127.0.0.1"}},"resource":"audit","action":"audit.view","effect":"allow"}' "\$local_rule")
curl --fail --silent --output /dev/null --cookie "\$admin_jar" \
  --header "x-csrf-token: \$csrf" --header 'content-type: application/json' \
  --data "\$local_rule_payload" \
  http://127.0.0.1:9080/api/v1/policy/rules
allowed_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --cookie "\$user_jar" \
  http://127.0.0.1:9080/api/v1/audit)
test "\$allowed_status" = 200
REMOTE

printf '%s\n' 'Trusted contextual ACL VM integration test passed.'
