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

{
printf '%s\n' "$administrator_password"
cat <<'REMOTE'
set -euo pipefail

readonly override_directory='/etc/systemd/system/homekhelperd.service.d'
readonly override_file="$override_directory/caddy-e2e.conf"
readonly caddyfile='/etc/caddy/Caddyfile'
readonly caddy_include='/etc/caddy/Caddyfile.d/homekhelper.caddy'
readonly caddy_import='import /etc/caddy/Caddyfile.d/homekhelper.caddy'
override_backup=$(mktemp)
override_existed=false
installed_caddy=false
was_active=false
backup=$(mktemp)
include_backup=$(mktemp)
include_existed=false
cp --preserve=mode,ownership,timestamps "$caddyfile" "$backup" 2>/dev/null || true
if [ -e "$override_file" ]; then
  override_existed=true
  cp --preserve=mode,ownership,timestamps "$override_file" "$override_backup"
fi
if [ -e "$caddy_include" ]; then
  include_existed=true
  cp --preserve=mode,ownership,timestamps "$caddy_include" "$include_backup"
fi
if systemctl is-active --quiet caddy.service; then
  was_active=true
fi

jar=$(mktemp)
secure_jar=''
secure_headers=''
hsts_headers=''
cleanup() {
  rm -f -- "$jar"
  rm -f -- "$secure_jar" "$secure_headers" "$hsts_headers"
  if [ "$override_existed" = true ]; then
    cp --preserve=mode,ownership,timestamps "$override_backup" "$override_file"
  else
    rm -f -- "$override_file"
  fi
  rmdir "$override_directory" 2>/dev/null || true
  if [ -s "$backup" ]; then
    cp --preserve=mode,ownership,timestamps "$backup" "$caddyfile"
  fi
  if [ "$include_existed" = true ]; then
    install --directory --mode 0755 /etc/caddy/Caddyfile.d
    cp --preserve=mode,ownership,timestamps "$include_backup" "$caddy_include"
  else
    rm -f -- "$caddy_include"
  fi
  rm -f -- "$backup" "$include_backup" "$override_backup"
  systemctl daemon-reload
  if [ "$was_active" = true ]; then
    systemctl restart caddy || true
  else
    systemctl stop caddy || true
  fi
  systemctl restart homekhelperd.service || true
  if [ "$installed_caddy" = true ]; then
    apt-get purge --yes --quiet caddy libnss3-tools || true
  fi
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
if ! dpkg-query --show --showformat='${db:Status-Status}' caddy 2>/dev/null | grep --quiet '^installed$'; then
  installed_caddy=true
fi
apt-get install --yes --quiet caddy
install --directory --mode 0755 /etc/caddy/Caddyfile.d "$override_directory"
cat > "$caddyfile" <<EOF
{
  # This disposable gate must not claim port 80, which may be used by an unrelated
  # VM-only workload. Managed VPN TLS publications still exercise Caddy on 443.
  auto_https disable_redirects
}

127.0.0.1:18080 {
  respond "HomeKhelper Caddy gate"
}

$caddy_import
EOF
printf '# HomeKhelper managed include\n' > "$caddy_include"
chmod 0644 "$caddy_include"
/usr/bin/caddy validate --config "$caddyfile" --adapter caddyfile
systemctl restart caddy
install --directory --mode 0755 "$override_directory"
printf '[Service]\nEnvironment=HOMEKHELPER_CADDY_RUNTIME=true\n' > "$override_file"
systemctl daemon-reload
systemctl restart homekhelperd.service
for attempt in 1 2 3 4 5; do
  curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
  if [ "$attempt" = 5 ]; then
    echo 'HomeKhelper did not become ready after enabling Caddy' >&2
    exit 1
  fi
  sleep 1
done

test -x /usr/bin/caddy
test -S /run/homekhelper/privileged.sock
systemctl is-active --quiet homekhelperd
systemctl is-active --quiet caddy
grep -Fqx "$caddy_import" "$caddyfile"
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
# The generated VPN-only route must be usable, not merely syntactically valid. Caddy's
# internal CA is expected here, so curl deliberately trusts this loopback-only test endpoint
# without adding its ephemeral CA to the VM trust store.
curl --silent --show-error --fail --insecure \
  --resolve vm-caddy.example.test:443:127.0.0.1 \
  https://vm-caddy.example.test/api/v1/health >/dev/null

# Exercise the browser security contract through the actual TLS-terminating proxy. The daemon
# trusts only the exact local Caddy peer address; the browser still talks HTTPS end to end.
printf '[Service]\nEnvironment=HOMEKHELPER_CADDY_RUNTIME=true\nEnvironment=HOMEKHELPER_EXTERNAL_TLS=true\nEnvironment=HOMEKHELPER_TRUSTED_PROXY_IPS=127.0.0.1\n' > "$override_file"
systemctl daemon-reload
systemctl restart homekhelperd.service
for attempt in 1 2 3 4 5; do
  curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
  if [ "$attempt" = 5 ]; then
    echo 'HomeKhelper did not become ready in external-TLS mode' >&2
    exit 1
  fi
  sleep 1
done
secure_jar=$(mktemp)
secure_headers=$(mktemp)
hsts_headers=$(mktemp)
secure_login=$(curl --fail --silent --show-error --insecure \
  --resolve vm-caddy.example.test:443:127.0.0.1 --cookie-jar "$secure_jar" \
  --dump-header "$secure_headers" --header 'content-type: application/json' \
  --data "{\"username\":\"integration-admin\",\"password\":\"${HOMEKHELPER_VM_ADMIN_PASSWORD}\"}" \
  https://vm-caddy.example.test/api/v1/auth/login)
secure_csrf=$(printf '%s' "$secure_login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
test -n "$secure_csrf"
grep -i --quiet '^set-cookie: homekhelper_session=.*; Secure' "$secure_headers"
curl --silent --show-error --fail --insecure \
  --resolve vm-caddy.example.test:443:127.0.0.1 --cookie "$secure_jar" \
  https://vm-caddy.example.test/api/v1/auth/session >/dev/null
csrf_status=$(curl --silent --output /dev/null --write-out '%{http_code}' --insecure \
  --resolve vm-caddy.example.test:443:127.0.0.1 --cookie "$secure_jar" \
  --header 'content-type: application/json' --data '{}' \
  https://vm-caddy.example.test/api/v1/plugins/vpn.reverse-proxy.caddy/operations/apply)
test "$csrf_status" = 403
curl --silent --show-error --fail --insecure \
  --resolve vm-caddy.example.test:443:127.0.0.1 --cookie "$secure_jar" \
  --header "x-csrf-token: $secure_csrf" --header 'content-type: application/json' \
  --data '{}' https://vm-caddy.example.test/api/v1/plugins/vpn.reverse-proxy.caddy/operations/apply >/dev/null
curl --silent --show-error --insecure --dump-header "$hsts_headers" --output /dev/null \
  --resolve vm-caddy.example.test:443:127.0.0.1 \
  https://vm-caddy.example.test/api/v1/health
grep -i --quiet '^strict-transport-security:' "$hsts_headers"

# Edit the persisted route through the same API used by Apps deployment changes, then apply it
# through the live Caddy provider. This checks an actual route update rather than only the first
# publication. Restore the original hostname immediately so later checks and DB state stay stable.
post 'vpn.reverse-proxy/operations/upsert' \
  '{"id":"vm-caddy","app_id":"test-app","hostname":"vm-caddy-edited.example.test","bind_address":"127.0.0.1","upstream_port":9080,"mode":"vpn_only"}' >/dev/null
post 'vpn.reverse-proxy.caddy/operations/apply' '{}' >/dev/null
grep --fixed-strings --quiet 'vm-caddy-edited.example.test' /etc/caddy/Caddyfile.d/homekhelper.caddy
if grep --fixed-strings --quiet 'vm-caddy.example.test' /etc/caddy/Caddyfile.d/homekhelper.caddy; then
  echo 'Caddy retained the old route after editing the publication' >&2
  exit 1
fi
curl --silent --show-error --fail --insecure \
  --resolve vm-caddy-edited.example.test:443:127.0.0.1 \
  https://vm-caddy-edited.example.test/api/v1/health >/dev/null
post 'vpn.reverse-proxy/operations/upsert' \
  '{"id":"vm-caddy","app_id":"test-app","hostname":"vm-caddy.example.test","bind_address":"127.0.0.1","upstream_port":9080,"mode":"vpn_only"}' >/dev/null
post 'vpn.reverse-proxy.caddy/operations/apply' '{}' >/dev/null
grep --fixed-strings --quiet 'vm-caddy.example.test' /etc/caddy/Caddyfile.d/homekhelper.caddy
if grep --fixed-strings --quiet 'vm-caddy-edited.example.test' /etc/caddy/Caddyfile.d/homekhelper.caddy; then
  echo 'Caddy retained the edited route after restoring the original publication' >&2
  exit 1
fi

# A prior restrictive helper service umask must not leave an unchanged include unreadable to the
# Caddy service. Re-applying identical desired state repairs only its mode; no new publication is
# needed for recovery.
chmod 600 /etc/caddy/Caddyfile.d/homekhelper.caddy
post 'vpn.reverse-proxy.caddy/operations/apply' '{}' >/dev/null
test "$(stat --format=%a /etc/caddy/Caddyfile.d/homekhelper.caddy)" = 644
systemctl is-active --quiet caddy
REMOTE
} | nice -n 19 taskset -c 2 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" root@127.0.0.1 \
    'IFS= read -r HOMEKHELPER_VM_ADMIN_PASSWORD; export HOMEKHELPER_VM_ADMIN_PASSWORD; exec bash -s'

printf '%s\n' 'Caddy VM integration test passed.'
