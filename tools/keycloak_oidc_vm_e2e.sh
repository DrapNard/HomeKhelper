#!/usr/bin/env bash
# Run a complete HTTPS Keycloak OIDC test only in an explicitly approved disposable VM.
set -euo pipefail

: "${HOMEKHELPER_RUN_KEYCLOAK_VM_E2E:?set to 1 to provision Keycloak in the disposable VM}"
[[ $HOMEKHELPER_RUN_KEYCLOAK_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_KEYCLOAK_VM_E2E must be 1' >&2
    exit 2
}

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"

cargo build -p homekhelperd -p homectl
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -P "$ssh_port" \
    target/debug/homekhelperd target/debug/homectl \
    tools/ui_browser_vm_e2e.py tools/oidc_keycloak_vm_e2e.py \
    "$ssh_target:/tmp/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -p "$ssh_port" "$ssh_target" 'bash -s' <<'REMOTE'
set -euo pipefail

readonly test_root=$(mktemp -d /tmp/homekhelper-keycloak-e2e.XXXXXX)
readonly app_root=$(mktemp -d /var/lib/homekhelper-keycloak-e2e.XXXXXX)
readonly container_name="homekhelper-keycloak-e2e-$$"
# Avoid colliding with another developer's loopback test service. The container and daemon are
# both bound to loopback only, and their names are unique to this remote shell.
readonly port_offset=$(( $$ % 10000 ))
readonly issuer_port=$(( 20000 + port_offset ))
readonly daemon_port=$(( 30000 + port_offset ))
# Pinned after a successful VM integration run. Do not replace with a moving image tag.
readonly keycloak_image='quay.io/keycloak/keycloak@sha256:bbb299c7e58a2c61c683dc3439da3e2698e005ca88ba6fd249629311d70250ab'

cleanup() {
  if [[ -f $app_root/daemon.pid ]]; then
    kill "$(cat "$app_root/daemon.pid")" 2>/dev/null || true
  fi
  docker rm -f "$container_name" >/dev/null 2>&1 || true
  rm -rf -- "$test_root" "$app_root"
}
finish() {
  status=$?
  if (( status != 0 )) && [[ -f $app_root/daemon.log ]]; then
    printf '%s\n' 'HomeKhelper OIDC test daemon log:' >&2
    tail -n 80 "$app_root/daemon.log" >&2 || true
  fi
  if (( status != 0 )); then
    printf '%s\n' 'Keycloak OIDC test provider log:' >&2
    docker logs --tail 80 "$container_name" >&2 || true
  fi
  cleanup
  exit "$status"
}
trap finish EXIT

export DEBIAN_FRONTEND=noninteractive
if ! command -v docker >/dev/null; then
  apt-get update >/dev/null
  apt-get install --yes docker.io >/dev/null
  systemctl enable --now docker
fi
if ! command -v certutil >/dev/null; then
  apt-get update >/dev/null
  apt-get install --yes libnss3-tools >/dev/null
fi

openssl req -x509 -new -nodes -newkey rsa:2048 \
  -keyout "$test_root/ca.key" -out "$test_root/ca.crt" -days 1 \
  -subj '/CN=HomeKhelper Keycloak E2E CA' >/dev/null 2>&1
openssl req -new -nodes -newkey rsa:2048 \
  -keyout "$test_root/keycloak.key" -out "$test_root/keycloak.csr" \
  -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' >/dev/null 2>&1
openssl x509 -req -in "$test_root/keycloak.csr" -CA "$test_root/ca.crt" \
  -CAkey "$test_root/ca.key" -CAcreateserial -out "$test_root/keycloak.crt" \
  -days 1 -copy_extensions copy >/dev/null 2>&1
chmod 0644 "$test_root/keycloak.key"

keycloak_admin_password=$(openssl rand -base64 32)
user_password=$(openssl rand -base64 30)
printf '%s' "$user_password" > "$test_root/user-password"
chmod 0600 "$test_root/user-password"

docker run -d --name "$container_name" --restart=no -p "127.0.0.1:${issuer_port}:8443" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$keycloak_admin_password" \
  -v "$test_root/keycloak.crt:/opt/keycloak/conf/tls.crt:ro" \
  -v "$test_root/keycloak.key:/opt/keycloak/conf/tls.key:ro" \
  "$keycloak_image" start-dev \
  --https-certificate-file=/opt/keycloak/conf/tls.crt \
  --https-certificate-key-file=/opt/keycloak/conf/tls.key \
  --hostname="https://localhost:${issuer_port}" >/dev/null
# A fresh Keycloak 26 container may spend more than 45 seconds augmenting Quarkus and starting
# HTTPS on a cold Debian guest. Keep polling the health endpoint rather than turning ordinary
# first-start latency into a flaky TLS error; the failure trap below still emits provider logs.
for _ in $(seq 1 120); do
  curl --fail --silent --cacert "$test_root/ca.crt" \
    "https://localhost:${issuer_port}/realms/master/.well-known/openid-configuration" >/dev/null && break
  sleep 1
done
curl --fail --silent --cacert "$test_root/ca.crt" \
  "https://localhost:${issuer_port}/realms/master/.well-known/openid-configuration" >/dev/null

docker exec -e KCADM_CONFIG=/tmp/homekhelper-kcadm.config "$container_name" \
  /opt/keycloak/bin/kcadm.sh config credentials --server http://localhost:8080 \
  --realm master --user admin --password "$keycloak_admin_password" >/dev/null
docker exec -e KCADM_CONFIG=/tmp/homekhelper-kcadm.config "$container_name" \
  /opt/keycloak/bin/kcadm.sh create realms -s realm=hkh -s enabled=true >/dev/null
client_id=$(docker exec -e KCADM_CONFIG=/tmp/homekhelper-kcadm.config "$container_name" \
  /opt/keycloak/bin/kcadm.sh create clients -r hkh -s clientId=homekhelper \
  -s enabled=true -s publicClient=false -s standardFlowEnabled=true \
  -s "redirectUris=[\"http://127.0.0.1:${daemon_port}/api/v1/auth/oidc/keycloak/callback\"]" \
  -s "webOrigins=[\"http://127.0.0.1:${daemon_port}\"]" -i)
test -n "$client_id"
# Keycloak owns the confidential-client credential.  Recent Keycloak releases intentionally
# ignore a caller-supplied `secret` during client creation, so read the generated secret from
# the authenticated Admin API instead of storing a value which may not be the live credential.
# It remains only in shell memory before being sent directly to SecretStore on stdin.
client_secret=$(docker exec -e KCADM_CONFIG=/tmp/homekhelper-kcadm.config "$container_name" \
  /opt/keycloak/bin/kcadm.sh get "clients/${client_id}/client-secret" -r hkh \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["value"])')
test -n "$client_secret"
# Exercise a provider-owned group claim end-to-end. The mapper is deliberately attached to the
# client, rather than relying on a realm-default mapper, so this test remains self-contained and
# verifies the claim HomeKhelper receives from a conventional OIDC provider configuration.
group_id=$(docker exec -e KCADM_CONFIG=/tmp/homekhelper-kcadm.config "$container_name" \
  /opt/keycloak/bin/kcadm.sh create groups -r hkh -s name=family -i)
test -n "$group_id"
docker exec -e KCADM_CONFIG=/tmp/homekhelper-kcadm.config "$container_name" \
  /opt/keycloak/bin/kcadm.sh create "clients/${client_id}/protocol-mappers/models" -r hkh \
  -s name=groups -s protocol=openid-connect -s protocolMapper=oidc-group-membership-mapper \
  -s 'config."claim.name"=groups' -s 'config."full.path"=false' \
  -s 'config."id.token.claim"=true' -s 'config."access.token.claim"=true' \
  -s 'config."userinfo.token.claim"=true' >/dev/null
user_id=$(docker exec -e KCADM_CONFIG=/tmp/homekhelper-kcadm.config "$container_name" \
  /opt/keycloak/bin/kcadm.sh create users -r hkh -s username=oidc-test-user -s enabled=true \
  -s email=oidc-test-user@example.invalid -s emailVerified=true \
  -s firstName=OIDC -s lastName='Test User' -i)
test -n "$user_id"
docker exec -e KCADM_CONFIG=/tmp/homekhelper-kcadm.config "$container_name" \
  /opt/keycloak/bin/kcadm.sh set-password -r hkh --username oidc-test-user --new-password "$user_password" >/dev/null
docker exec -e KCADM_CONFIG=/tmp/homekhelper-kcadm.config "$container_name" \
  /opt/keycloak/bin/kcadm.sh update "users/${user_id}/groups/${group_id}" -r hkh -n >/dev/null

chown homekhelper:homekhelper "$app_root"
install -o homekhelper -g homekhelper -m 0755 /tmp/homekhelperd "$app_root/homekhelperd"
install -o homekhelper -g homekhelper -m 0755 /tmp/homectl "$app_root/homectl"
install -o homekhelper -g homekhelper -m 0644 "$test_root/ca.crt" "$app_root/oidc-ca.crt"
printf '%s' "$client_secret" | runuser -u homekhelper -- "$app_root/homectl" secret put \
  oidc.client-secret keycloak --state-path "$app_root/homekhelper.db" >/dev/null
runuser -u homekhelper -- env \
  HOMEKHELPER_LISTEN="127.0.0.1:${daemon_port}" \
  HOMEKHELPER_STATE_PATH="$app_root/homekhelper.db" \
  HOMEKHELPER_MANAGED_SHARE_ROOT="$app_root/shares" \
  HOMEKHELPER_OIDC_PROVIDER_ID=keycloak \
  HOMEKHELPER_OIDC_ISSUER="https://localhost:${issuer_port}/realms/hkh" \
  HOMEKHELPER_OIDC_CLIENT_ID=homekhelper \
  HOMEKHELPER_OIDC_REDIRECT_URI="http://127.0.0.1:${daemon_port}/api/v1/auth/oidc/keycloak/callback" \
  HOMEKHELPER_OIDC_CLIENT_SECRET_KEY=keycloak \
  HOMEKHELPER_OIDC_CA_CERTIFICATE="$app_root/oidc-ca.crt" \
  nohup "$app_root/homekhelperd" > "$app_root/daemon.log" 2>&1 &
echo $! > "$app_root/daemon.pid"
for _ in $(seq 1 30); do
  curl --fail --silent "http://127.0.0.1:${daemon_port}/api/v1/auth/status" >/dev/null && break
  sleep 1
done
recovery_password=$(openssl rand -base64 32)
bootstrap_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header 'content-type: application/json' \
  --data "{\"username\":\"recovery-admin\",\"display_name\":\"Recovery Admin\",\"password\":\"$recovery_password\"}" \
  "http://127.0.0.1:${daemon_port}/api/v1/auth/bootstrap")
test "$bootstrap_status" = 201

HOMEKHELPER_OIDC_BASE_URL="http://127.0.0.1:${daemon_port}" \
HOMEKHELPER_OIDC_ISSUER_PREFIX="https://localhost:${issuer_port}/" \
HOMEKHELPER_OIDC_CA_CERTIFICATE="$test_root/ca.crt" \
HOMEKHELPER_OIDC_TEST_PASSWORD="$(cat "$test_root/user-password")" \
HOMEKHELPER_OIDC_TEST_ATTEMPTS=3 \
python3 /tmp/oidc_keycloak_vm_e2e.py
REMOTE

printf '%s\n' 'Reproducible Keycloak HTTPS OIDC VM integration test passed.'
