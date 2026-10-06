#!/usr/bin/env bash
# Exercise HomeKhelper as an OIDC authorization server in an explicitly supplied disposable VM.
# It uses only the guest loopback interface and a temporary unprivileged daemon state directory.
set -euo pipefail

: "${HOMEKHELPER_RUN_OIDC_PROVIDER_VM_E2E:?set to 1 to run the OIDC provider VM check}"
[[ $HOMEKHELPER_RUN_OIDC_PROVIDER_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_OIDC_PROVIDER_VM_E2E must be 1' >&2
    exit 2
}

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"

[[ -f $ssh_key && -f $known_hosts ]] || {
    printf '%s\n' 'a provisioned disposable VM and its SSH identity are required' >&2
    exit 2
}

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root_directory"
cargo build -p homekhelperd

scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" \
    target/debug/homekhelperd "$ssh_target:/tmp/homekhelperd-oidc-provider-e2e"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" 'bash -s' <<'REMOTE'
set -euo pipefail

readonly test_root=$(mktemp -d /tmp/homekhelper-oidc-provider-e2e.XXXXXX)
readonly port=$((34000 + ($$ % 10000)))
readonly daemon="$test_root/homekhelperd"
readonly state="$test_root/homekhelper.db"
readonly payload="$test_root/bootstrap.json"
readonly login="$test_root/login.json"
readonly cookies="$test_root/cookies.txt"
readonly headers="$test_root/authorize.headers"

cleanup() {
    if [[ -f $test_root/daemon.pid ]]; then
        kill "$(cat "$test_root/daemon.pid")" 2>/dev/null || true
    fi
    rm -rf -- "$test_root"
}
finish() {
    local status=$?
    if (( status != 0 )) && [[ -f $test_root/daemon.log ]]; then
        printf '%s\n' 'OIDC provider VM daemon log:' >&2
        tail -n 80 "$test_root/daemon.log" >&2 || true
    fi
    cleanup
    exit "$status"
}
trap finish EXIT

install -o homekhelper -g homekhelper -m 0755 /tmp/homekhelperd-oidc-provider-e2e "$daemon"
chown homekhelper:homekhelper "$test_root"
runuser -u homekhelper -- env \
    HOMEKHELPER_LISTEN="127.0.0.1:${port}" \
    HOMEKHELPER_STATE_PATH="$state" \
    HOMEKHELPER_MANAGED_SHARE_ROOT="$test_root/shares" \
    HOMEKHELPER_OIDC_PROVIDER_ISSUER='https://homekhelper.invalid' \
    nohup "$daemon" > "$test_root/daemon.log" 2>&1 &
echo $! > "$test_root/daemon.pid"
for _ in $(seq 1 30); do
    curl --fail --silent "http://127.0.0.1:${port}/api/v1/auth/status" >/dev/null && break
    sleep 1
done
curl --fail --silent "http://127.0.0.1:${port}/api/v1/auth/status" >/dev/null

password=$(openssl rand -base64 30)
python3 - "$password" > "$payload" <<'PY'
import json
import sys
print(json.dumps({
    "username": "oidc-provider-admin",
    "display_name": "OIDC Provider E2E",
    "password": sys.argv[1],
}))
PY
chmod 0600 "$payload"
curl --fail --silent --header 'content-type: application/json' --data-binary "@$payload" \
    "http://127.0.0.1:${port}/api/v1/auth/bootstrap" >/dev/null
curl --fail --silent -c "$cookies" --header 'content-type: application/json' \
    --data-binary "@$payload" "http://127.0.0.1:${port}/api/v1/auth/login" > "$login"
csrf=$(python3 - "$login" <<'PY'
import json
import sys
print(json.load(open(sys.argv[1]))["csrf_token"])
PY
)

curl --fail --silent "http://127.0.0.1:${port}/.well-known/openid-configuration" |
    python3 -c 'import json,sys; x=json.load(sys.stdin); assert x["issuer"] == "https://homekhelper.invalid"; assert x["code_challenge_methods_supported"] == ["S256"]'
curl --fail --silent "http://127.0.0.1:${port}/.well-known/jwks.json" |
    python3 -c 'import json,sys; x=json.load(sys.stdin); assert x["keys"][0]["alg"] == "EdDSA"'

client_payload="$test_root/client.json"
printf '%s' '{"id":"vm-e2e-client","name":"VM E2E client","redirect_uris":["https://client.example/callback"],"allowed_scopes":["openid","profile"]}' > "$client_payload"
curl --fail --silent -b "$cookies" -H "x-csrf-token: $csrf" -H 'content-type: application/json' \
    --data-binary "@$client_payload" "http://127.0.0.1:${port}/api/v1/oidc/provider/clients" >/dev/null

consent_payload="$test_root/consent.json"
printf '%s' '{"client_id":"vm-e2e-client","scope":"openid profile"}' > "$consent_payload"
[[ $(curl --silent -o /dev/null -w '%{http_code}' -b "$cookies" -H 'content-type: application/json' \
    --data-binary "@$consent_payload" "http://127.0.0.1:${port}/api/v1/oidc/provider/consents") == 403 ]]
curl --fail --silent -b "$cookies" -H "x-csrf-token: $csrf" -H 'content-type: application/json' \
    --data-binary "@$consent_payload" "http://127.0.0.1:${port}/api/v1/oidc/provider/consents" >/dev/null

readonly verifier='a23456789012345678901234567890123456789012345'
readonly challenge='i-jYpu1y2qi2PwjnXqrzrpDUtATQsOoWp3HnIGueUQY'
curl --fail --silent -D "$headers" -o /dev/null -b "$cookies" \
    "http://127.0.0.1:${port}/oidc/authorize?client_id=vm-e2e-client&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&response_type=code&scope=openid%20profile&state=vm-e2e&nonce=nonce&code_challenge=${challenge}&code_challenge_method=S256"
code=$(python3 - "$headers" <<'PY'
import sys
from urllib.parse import parse_qs, urlparse
for line in open(sys.argv[1]):
    if line.lower().startswith("location:"):
        print(parse_qs(urlparse(line.split(":", 1)[1].strip()).query)["code"][0])
        break
else:
    raise SystemExit("missing OIDC authorization redirect")
PY
)
token_payload="grant_type=authorization_code&client_id=vm-e2e-client&code=${code}&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&code_verifier=${verifier}"
token=$(curl --fail --silent -H 'content-type: application/x-www-form-urlencoded' --data "$token_payload" \
    "http://127.0.0.1:${port}/oidc/token")
python3 - "$token" <<'PY'
import base64
import json
import sys
reply=json.loads(sys.argv[1])
assert reply["token_type"] == "Bearer"
payload=reply["id_token"].split(".")[1]
payload += "=" * (-len(payload) % 4)
claims=json.loads(base64.urlsafe_b64decode(payload))
assert claims["iss"] == "https://homekhelper.invalid"
assert claims["aud"] == "vm-e2e-client"
assert claims["preferred_username"] == "oidc-provider-admin"
PY
[[ $(curl --silent -o /dev/null -w '%{http_code}' -H 'content-type: application/x-www-form-urlencoded' \
    --data "$token_payload" "http://127.0.0.1:${port}/oidc/token") == 401 ]]

# Consent revocation must prevent a previously authorized relying party from receiving another
# code, and client removal must invalidate that relying-party boundary altogether.
[[ $(curl --silent -o /dev/null -w '%{http_code}' -X DELETE -b "$cookies" -H "x-csrf-token: $csrf" \
    "http://127.0.0.1:${port}/api/v1/oidc/provider/consents/vm-e2e-client") == 204 ]]
[[ $(curl --silent -o /dev/null -w '%{http_code}' -b "$cookies" \
    "http://127.0.0.1:${port}/oidc/authorize?client_id=vm-e2e-client&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&response_type=code&scope=openid%20profile&state=revoked&nonce=nonce&code_challenge=${challenge}&code_challenge_method=S256") == 403 ]]
curl --fail --silent -b "$cookies" -H "x-csrf-token: $csrf" -H 'content-type: application/json' \
    --data-binary "@$consent_payload" "http://127.0.0.1:${port}/api/v1/oidc/provider/consents" >/dev/null
[[ $(curl --silent -o /dev/null -w '%{http_code}' -X DELETE -b "$cookies" -H "x-csrf-token: $csrf" \
    "http://127.0.0.1:${port}/api/v1/oidc/provider/clients/vm-e2e-client") == 204 ]]
[[ $(curl --silent -o /dev/null -w '%{http_code}' -b "$cookies" \
    "http://127.0.0.1:${port}/oidc/authorize?client_id=vm-e2e-client&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&response_type=code&scope=openid%20profile&state=deleted&nonce=nonce&code_challenge=${challenge}&code_challenge_method=S256") == 403 ]]
REMOTE

printf '%s\n' 'HomeKhelper OIDC provider VM integration test passed.'
