#!/usr/bin/env bash
# Exercise the physical root-only local-account recovery path in a disposable Debian VM.
set -euo pipefail

: "${HOMEKHELPER_RUN_RECOVERY_VM_E2E:?set to 1 to run this disposable-VM test}"
[[ $HOMEKHELPER_RUN_RECOVERY_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_RECOVERY_VM_E2E must be 1' >&2
    exit 2
}
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set a fresh disposable VM administrator password}"

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly admin_password_base64=$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$admin_password_base64'" <<'REMOTE'
set -euo pipefail

readonly administrator='recovery-e2e-admin'
readonly original_password=$(printf '%s' "$1" | base64 --decode)
readonly replacement_password=$(openssl rand -base64 36 | tr -d '\n')
readonly jar=$(mktemp)
cleanup() {
  rm -f -- "$jar"
}
trap cleanup EXIT

json_payload() {
  python3 - "$@" <<'PY'
import json
import sys
print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))
PY
}

# This gate is deliberately run only against a fresh disposable VM.  Accepting an existing
# account would make a missing recovery credential look like a successful test.
bootstrap=$(json_payload username "$administrator" display_name 'Recovery E2E Administrator' password "$original_password")
bootstrap_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header 'content-type: application/json' --data "$bootstrap" \
  http://127.0.0.1:9080/api/v1/auth/bootstrap)
test "$bootstrap_status" = 201

login=$(json_payload username "$administrator" password "$original_password")
curl --fail --silent --cookie-jar "$jar" --header 'content-type: application/json' \
  --data "$login" http://127.0.0.1:9080/api/v1/auth/login >/dev/null

# The recovery command reads the replacement only from stdin and requires an explicit local
# acknowledgement.  It is executed as root in the guest, never over the HTTP API.
printf '%s' "$replacement_password" |
  /usr/bin/homectl recovery reset-password "$administrator" \
    --i-understand-this-resets-local-access >/dev/null

# The browser session issued before recovery is revoked, as is the prior password.
session_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --cookie "$jar" http://127.0.0.1:9080/api/v1/auth/session)
test "$session_status" = 401
old_login_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header 'content-type: application/json' --data "$login" \
  http://127.0.0.1:9080/api/v1/auth/login)
test "$old_login_status" = 401

replacement_login=$(json_payload username "$administrator" password "$replacement_password")
replacement_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header 'content-type: application/json' --data "$replacement_login" \
  http://127.0.0.1:9080/api/v1/auth/login)
test "$replacement_status" = 200
REMOTE

printf '%s\n' 'Local account recovery VM integration test passed.'
