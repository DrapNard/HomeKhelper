#!/usr/bin/env bash
# Exercise the WebDAV provider on an already provisioned disposable Debian VM.
# This only uses the VM loopback API; it never touches a host disk.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"
readonly admin_password="${HOMEKHELPER_VM_ADMIN_PASSWORD}"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" -i "${ssh_key}" -p "${ssh_port}" "${ssh_target}" 'bash -s' <<REMOTE
set -euo pipefail
cookie_jar="\$(mktemp)"
cleanup() {
  if [ -n "\${csrf:-}" ]; then
    curl --silent --show-error --output /dev/null --cookie "\$cookie_jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{"id":"integration-webdav"}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove || true
    curl --silent --show-error --output /dev/null --cookie "\$cookie_jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{"id":"integration-webdav-denied"}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove || true
  fi
  rm -f -- "\$cookie_jar"
  rm -f -- /srv/homekhelper/shares/integration-webdav/probe.txt
  rmdir /srv/homekhelper/shares/integration-webdav 2>/dev/null || true
  rmdir /srv/homekhelper/shares/integration-webdav-denied 2>/dev/null || true
}
trap cleanup EXIT
rm -f -- /srv/homekhelper/shares/integration-webdav/probe.txt
rmdir /srv/homekhelper/shares/integration-webdav 2>/dev/null || true
rmdir /srv/homekhelper/shares/integration-webdav-denied 2>/dev/null || true
test ! -e /srv/homekhelper/shares/integration-webdav
test ! -e /srv/homekhelper/shares/integration-webdav-denied
login=\$(curl --fail --silent --show-error --cookie-jar "\$cookie_jar" --header 'content-type: application/json' --data '{"username":"integration-admin","password":"${admin_password}"}' http://127.0.0.1:9080/api/v1/auth/login)
csrf=\$(printf '%s' "\$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
test -n "\$csrf"
token_response=\$(curl --fail --silent --show-error --cookie "\$cookie_jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/auth/tokens)
api_token=\$(printf '%s' "\$token_response" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
test -n "\$api_token"
install --directory --owner homekhelper --group homekhelper --mode 0750 \
  /srv/homekhelper/shares/integration-webdav
install --directory --owner homekhelper --group homekhelper --mode 0750 \
  /srv/homekhelper/shares/integration-webdav-denied
invalid_client_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --cookie "\$cookie_jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{"id":"integration-webdav-invalid","name":"Integration WebDAV Invalid","path":"integration-webdav-denied","protocol":"webdav","read_only":true,"allowed_clients":["files.example.test"]}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert)
test "\$invalid_client_status" = 400
curl --fail --silent --show-error --cookie "\$cookie_jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{"id":"integration-webdav-denied","name":"Integration WebDAV Denied","path":"integration-webdav-denied","protocol":"webdav","read_only":true,"allowed_clients":["192.0.2.0/24"]}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert >/dev/null
for attempt in 1 2 3 4 5; do
  test -f /etc/homekhelper/webdav.json && grep --fixed-strings --quiet 'integration-webdav-denied' /etc/homekhelper/webdav.json && break
  sleep 1
done
for attempt in 1 2 3 4 5; do
  systemctl is-active --quiet homekhelper-webdav && break
  sleep 1
done
systemctl is-active --quiet homekhelper-webdav
for attempt in 1 2 3 4 5; do
  if (exec 3<>/dev/tcp/127.0.0.1/9844) 2>/dev/null; then
    exec 3>&-
    break
  fi
  sleep 1
done
network_denied_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --header "authorization: Bearer \$api_token" http://127.0.0.1:9844/dav/integration-webdav-denied/probe.txt)
test "\$network_denied_status" = 403
curl --fail --silent --show-error --cookie "\$cookie_jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{"id":"integration-webdav-denied"}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove >/dev/null
curl --fail --silent --show-error --cookie "\$cookie_jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{"id":"integration-webdav","name":"Integration WebDAV","path":"integration-webdav","protocol":"webdav","read_only":false,"allowed_clients":[]}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert >/dev/null
for attempt in 1 2 3 4 5; do
  systemctl is-active --quiet homekhelper-webdav && break
  sleep 1
done
systemctl is-active --quiet homekhelper-webdav
for attempt in 1 2 3 4 5; do
  if (exec 3<>/dev/tcp/127.0.0.1/9844) 2>/dev/null; then
    exec 3>&-
    break
  fi
  sleep 1
done
(exec 3<>/dev/tcp/127.0.0.1/9844) 2>/dev/null
exec 3>&-
anonymous_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' http://127.0.0.1:9844/dav/integration-webdav/probe.txt)
test "\$anonymous_status" = 403
csrf_denied_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --request PUT --cookie "\$cookie_jar" --data-binary 'must not be written' http://127.0.0.1:9844/dav/integration-webdav/csrf-denied.txt)
test "\$csrf_denied_status" = 403
curl --fail --silent --show-error --request PUT --header "authorization: Bearer \$api_token" --data-binary 'webdav integration payload' http://127.0.0.1:9844/dav/integration-webdav/probe.txt >/dev/null
body=\$(curl --fail --silent --show-error --header "authorization: Bearer \$api_token" http://127.0.0.1:9844/dav/integration-webdav/probe.txt)
test "\$body" = 'webdav integration payload'
curl --fail --silent --show-error --request PROPFIND --header "authorization: Bearer \$api_token" http://127.0.0.1:9844/dav/integration-webdav/ | grep --quiet 'probe.txt'
curl --fail --silent --show-error --cookie "\$cookie_jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{"id":"integration-webdav"}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove >/dev/null
csrf=''
for attempt in 1 2 3 4 5; do
  ! systemctl is-active --quiet homekhelper-webdav && break
  sleep 1
done
! systemctl is-active --quiet homekhelper-webdav
REMOTE
printf '%s\n' 'WebDAV VM integration test passed.'
