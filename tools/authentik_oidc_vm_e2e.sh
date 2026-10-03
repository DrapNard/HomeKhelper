#!/usr/bin/env bash
# Run a fully local, disposable Authentik OIDC browser test in an already-provisioned Debian VM.
set -euo pipefail

: "${HOMEKHELPER_RUN_AUTHENTIK_VM_E2E:?set to 1 to start the disposable Authentik fixture}"
[[ $HOMEKHELPER_RUN_AUTHENTIK_VM_E2E == 1 ]] || { printf '%s\n' 'HOMEKHELPER_RUN_AUTHENTIK_VM_E2E must be 1' >&2; exit 2; }
# Explicit pins keep this test reproducible and prevent a moving registry tag from silently
# changing the IdP under test. The values intentionally live in a caller environment, not Git.
for image_var in AUTHENTIK_SERVER_IMAGE AUTHENTIK_POSTGRES_IMAGE AUTHENTIK_REDIS_IMAGE AUTHENTIK_CADDY_IMAGE; do
  image_value=${!image_var:-}
  [[ $image_value == *@sha256:* ]] || { printf '%s\n' "$image_var must contain an immutable @sha256: image reference" >&2; exit 2; }
  # These values cross an SSH command boundary below. Container references never need shell
  # metacharacters, so reject them rather than interpolating an unexpected remote command.
  [[ $image_value =~ ^[A-Za-z0-9._/:@-]+$ ]] || { printf '%s\n' "$image_var contains unsupported image-reference characters" >&2; exit 2; }
done

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"

cargo build -p homekhelperd -p homectl
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
  -i "$ssh_key" -P "$ssh_port" target/debug/homekhelperd target/debug/homectl \
  tools/ui_browser_vm_e2e.py tools/oidc_authentik_vm_e2e.py tools/authentik_oidc_setup.py \
  tools/fixtures/authentik/compose.yaml tools/fixtures/authentik/Caddyfile "$ssh_target:/tmp/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
  -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
  "AUTHENTIK_SERVER_IMAGE='$AUTHENTIK_SERVER_IMAGE' AUTHENTIK_POSTGRES_IMAGE='$AUTHENTIK_POSTGRES_IMAGE' AUTHENTIK_REDIS_IMAGE='$AUTHENTIK_REDIS_IMAGE' AUTHENTIK_CADDY_IMAGE='$AUTHENTIK_CADDY_IMAGE' HOMEKHELPER_AUTHENTIK_E2E_KEEP_FAILURE='${HOMEKHELPER_AUTHENTIK_E2E_KEEP_FAILURE:-}' bash -s" <<'REMOTE'
set -euo pipefail

readonly test_root=$(mktemp -d /tmp/homekhelper-authentik-e2e.XXXXXX)
readonly app_root=$(mktemp -d /var/lib/homekhelper-authentik-e2e.XXXXXX)
readonly port_offset=$(( $$ % 10000 ))
readonly issuer_port=$(( 20000 + port_offset ))
readonly daemon_port=$(( 30000 + port_offset ))
compose_fixture() {
  if docker compose version >/dev/null 2>&1; then
    docker compose "$@"
  else
    docker-compose "$@"
  fi
}
cleanup() {
  if [[ -n ${HOMEKHELPER_AUTHENTIK_E2E_KEEP_FAILURE:-} ]]; then
    printf 'Authentik E2E failure state retained at %s and %s\n' "$test_root" "$app_root" >&2
    return
  fi
  [[ -f $app_root/daemon.pid ]] && kill "$(cat "$app_root/daemon.pid")" 2>/dev/null || true
  (cd "$test_root" && compose_fixture --env-file .env -f compose.yaml down --volumes --remove-orphans) >/dev/null 2>&1 || true
  rm -rf -- "$test_root" "$app_root"
}
finish() {
  status=$?
  if (( status != 0 )) && [[ -f $app_root/daemon.log ]]; then
    printf '%s\n' 'HomeKhelper Authentik test daemon log:' >&2
    tail -n 100 "$app_root/daemon.log" >&2 || true
  fi
  cleanup
  exit "$status"
}
trap finish EXIT
export DEBIAN_FRONTEND=noninteractive
if ! command -v docker >/dev/null; then
  apt-get update >/dev/null
  # Debian ships the standalone `docker-compose` package instead of Docker's
  # optional compose plugin. The wrapper above supports both package layouts.
  apt-get install --yes docker.io docker-compose libnss3-tools >/dev/null
  systemctl enable --now docker
elif ! command -v certutil >/dev/null; then
  apt-get update >/dev/null
  apt-get install --yes libnss3-tools >/dev/null
fi
compose_fixture version >/dev/null

# The standalone runner copies only the development binaries; unlike the package installer it
# has not created the unprivileged service account yet.  Keep the daemon and its SecretStore out
# of root even inside this disposable VM.
if ! getent passwd homekhelper >/dev/null; then
  useradd --system --user-group --create-home --home-dir /var/lib/homekhelper \
    --shell /usr/sbin/nologin homekhelper
fi
if ! command -v chromium >/dev/null; then
  apt-get update >/dev/null
  apt-get install --yes chromium >/dev/null
fi

install -m 0644 /tmp/compose.yaml "$test_root/compose.yaml"
install -m 0644 /tmp/Caddyfile "$test_root/Caddyfile"
mkdir "$test_root/tls"
openssl req -x509 -new -nodes -newkey rsa:2048 -keyout "$test_root/tls/ca.key" -out "$test_root/tls/ca.crt" -days 1 -subj '/CN=HomeKhelper Authentik E2E CA' \
  -addext 'basicConstraints=critical,CA:true' -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
openssl req -new -nodes -newkey rsa:2048 -keyout "$test_root/tls/issuer.key" -out "$test_root/tls/issuer.csr" -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -addext 'keyUsage=critical,digitalSignature,keyEncipherment' \
  -addext 'extendedKeyUsage=serverAuth' >/dev/null 2>&1
openssl x509 -req -in "$test_root/tls/issuer.csr" -CA "$test_root/tls/ca.crt" -CAkey "$test_root/tls/ca.key" -CAcreateserial -out "$test_root/tls/issuer.crt" -days 1 -copy_extensions copy >/dev/null 2>&1
chmod 0644 "$test_root/tls/issuer.key"
for secret_name in bootstrap-token client-secret user-password authentik-secret postgres-password bootstrap-password recovery-password; do
  openssl rand -base64 36 > "$test_root/$secret_name"
  chmod 0600 "$test_root/$secret_name"
done
{
  printf 'AUTHENTIK_SERVER_IMAGE=%s\n' "$AUTHENTIK_SERVER_IMAGE"
  printf 'AUTHENTIK_POSTGRES_IMAGE=%s\n' "$AUTHENTIK_POSTGRES_IMAGE"
  printf 'AUTHENTIK_REDIS_IMAGE=%s\n' "$AUTHENTIK_REDIS_IMAGE"
  printf 'AUTHENTIK_CADDY_IMAGE=%s\n' "$AUTHENTIK_CADDY_IMAGE"
  printf 'AUTHENTIK_SECRET_KEY=%s\n' "$(cat "$test_root/authentik-secret")"
  printf 'AUTHENTIK_BOOTSTRAP_PASSWORD=%s\n' "$(cat "$test_root/bootstrap-password")"
  printf 'AUTHENTIK_BOOTSTRAP_TOKEN=%s\n' "$(cat "$test_root/bootstrap-token")"
  printf 'AUTHENTIK_POSTGRES_PASSWORD=%s\n' "$(cat "$test_root/postgres-password")"
  printf 'AUTHENTIK_POSTGRESQL__PASSWORD=%s\n' "$(cat "$test_root/postgres-password")"
  printf 'AUTHENTIK_POSTGRESQL__HOST=postgresql\nAUTHENTIK_POSTGRESQL__USER=authentik\nAUTHENTIK_POSTGRESQL__NAME=authentik\nAUTHENTIK_REDIS__HOST=redis\n'
  printf 'AUTHENTIK_ERROR_REPORTING__ENABLED=false\nAUTHENTIK_HTTPS_PORT=%s\n' "$issuer_port"
} > "$test_root/.env"
chmod 0600 "$test_root/.env"
(cd "$test_root" && compose_fixture --env-file .env -f compose.yaml up -d)
for _ in $(seq 1 90); do
  curl --fail --silent --cacert "$test_root/tls/ca.crt" "https://localhost:${issuer_port}/-/health/live/" >/dev/null && break
  sleep 1
done
curl --fail --silent --cacert "$test_root/tls/ca.crt" "https://localhost:${issuer_port}/-/health/live/" >/dev/null

# The liveness endpoint is available before Authentik has loaded its database-backed API.
# Wait for the authenticated API so setup does not race its documented "authentik starting"
# response on slower disposable VMs.
for _ in $(seq 1 120); do
  curl --fail --silent --cacert "$test_root/tls/ca.crt" \
    -H "Authorization: Bearer $(cat "$test_root/bootstrap-token")" \
    "https://localhost:${issuer_port}/api/v3/flows/instances/?slug=default-provider-authorization-implicit-consent" >/dev/null && break
  sleep 1
done
curl --fail --silent --cacert "$test_root/tls/ca.crt" \
  -H "Authorization: Bearer $(cat "$test_root/bootstrap-token")" \
  "https://localhost:${issuer_port}/api/v3/flows/instances/?slug=default-provider-authorization-implicit-consent" >/dev/null

# The server API can become available while the worker is still installing its default flows.
# Do not start creating fixture users/providers until the authorization flow required below is
# actually present; retrying the setup itself would leave partial identities behind.
for _ in $(seq 1 120); do
  if curl --fail --silent --cacert "$test_root/tls/ca.crt" \
    -H "Authorization: Bearer $(cat "$test_root/bootstrap-token")" \
    "https://localhost:${issuer_port}/api/v3/flows/instances/?slug=default-provider-authorization-implicit-consent" | \
    python3 -c 'import json, sys; raise SystemExit(0 if len(json.load(sys.stdin).get("results", [])) == 1 else 1)'; then
    break
  fi
  sleep 1
done
curl --fail --silent --cacert "$test_root/tls/ca.crt" \
  -H "Authorization: Bearer $(cat "$test_root/bootstrap-token")" \
  "https://localhost:${issuer_port}/api/v3/flows/instances/?slug=default-provider-authorization-implicit-consent" | \
  python3 -c 'import json, sys; raise SystemExit(0 if len(json.load(sys.stdin).get("results", [])) == 1 else 1)'

python3 /tmp/authentik_oidc_setup.py --base-url "https://localhost:${issuer_port}" --ca-certificate "$test_root/tls/ca.crt" \
  --bootstrap-token-file "$test_root/bootstrap-token" --redirect-uri "http://127.0.0.1:${daemon_port}/api/v1/auth/oidc/authentik/callback" \
  --client-secret-file "$test_root/client-secret" --user-password-file "$test_root/user-password" --client-secret-output "$test_root/homekhelper-client-secret"

chown homekhelper:homekhelper "$app_root"
install -o homekhelper -g homekhelper -m 0755 /tmp/homekhelperd "$app_root/homekhelperd"
install -o homekhelper -g homekhelper -m 0755 /tmp/homectl "$app_root/homectl"
install -o homekhelper -g homekhelper -m 0644 "$test_root/tls/ca.crt" "$app_root/oidc-ca.crt"
runuser -u homekhelper -- "$app_root/homectl" secret put oidc.client-secret authentik --state-path "$app_root/homekhelper.db" < "$test_root/homekhelper-client-secret" >/dev/null
runuser -u homekhelper -- env HOMEKHELPER_LISTEN="127.0.0.1:${daemon_port}" HOMEKHELPER_STATE_PATH="$app_root/homekhelper.db" HOMEKHELPER_MANAGED_SHARE_ROOT="$app_root/shares" \
  HOMEKHELPER_OIDC_PROVIDER_ID=authentik HOMEKHELPER_OIDC_ISSUER="https://localhost:${issuer_port}/application/o/homekhelper/" HOMEKHELPER_OIDC_CLIENT_ID=homekhelper \
  HOMEKHELPER_OIDC_REDIRECT_URI="http://127.0.0.1:${daemon_port}/api/v1/auth/oidc/authentik/callback" HOMEKHELPER_OIDC_CLIENT_SECRET_KEY=authentik HOMEKHELPER_OIDC_CA_CERTIFICATE="$app_root/oidc-ca.crt" \
  nohup "$app_root/homekhelperd" > "$app_root/daemon.log" 2>&1 &
echo $! > "$app_root/daemon.pid"
for _ in $(seq 1 30); do curl --fail --silent "http://127.0.0.1:${daemon_port}/api/v1/auth/status" >/dev/null && break; sleep 1; done
curl --fail --silent "http://127.0.0.1:${daemon_port}/api/v1/auth/status" >/dev/null
# OIDC is deliberately unavailable before a recovery-capable local administrator exists.  This
# confirms the real precondition rather than enabling a test-only bypass.
recovery_password=$(tr -d '\n' < "$test_root/recovery-password")
bootstrap_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header 'content-type: application/json' \
  --data "{\"username\":\"recovery-admin\",\"display_name\":\"Recovery Admin\",\"password\":\"$recovery_password\"}" \
  "http://127.0.0.1:${daemon_port}/api/v1/auth/bootstrap")
test "$bootstrap_status" = 201
HOMEKHELPER_OIDC_BASE_URL="http://127.0.0.1:${daemon_port}" HOMEKHELPER_OIDC_ISSUER_PREFIX="https://localhost:${issuer_port}/" HOMEKHELPER_OIDC_CA_CERTIFICATE="$test_root/tls/ca.crt" HOMEKHELPER_OIDC_TEST_PASSWORD_FILE="$test_root/user-password" python3 /tmp/oidc_authentik_vm_e2e.py
REMOTE

printf '%s\n' 'Authentik HTTPS OIDC VM integration test passed.'
