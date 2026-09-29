#!/usr/bin/env bash
# Exercise the Unbound provider only on the disposable loopback-only Debian VM. The temporary
# resolver binds 127.0.0.1:53536, never changes the VM resolver, and restores package state.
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
readonly override_file="$override_directory/unbound-e2e.conf"
readonly unbound_main='/etc/unbound/unbound.conf'
readonly unbound_include='/etc/unbound/unbound.conf.d/homekhelper.conf'
installed_unbound=false
was_active=false
backup=$(mktemp)
cp --preserve=mode,ownership,timestamps "$unbound_main" "$backup" 2>/dev/null || true
if systemctl is-active --quiet unbound.service; then was_active=true; fi

jar=$(mktemp)
cleanup() {
  rm -f -- "$jar" "$override_file" "$unbound_include"
  rmdir /etc/unbound/unbound.conf.d 2>/dev/null || true
  if [ -s "$backup" ]; then cp --preserve=mode,ownership,timestamps "$backup" "$unbound_main"; else rm -f -- "$unbound_main"; fi
  rm -f -- "$backup"
  systemctl daemon-reload
  if [ "$was_active" = true ]; then systemctl restart unbound.service || true; else systemctl stop unbound.service || true; fi
  systemctl restart homekhelperd.service || true
  if [ "$installed_unbound" = true ]; then apt-get purge --yes --quiet unbound || true; fi
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
if ! dpkg-query --show --showformat='${db:Status-Status}' unbound 2>/dev/null | grep --quiet '^installed$'; then installed_unbound=true; fi
apt-get install --yes --quiet unbound
install --directory --mode 0755 /etc/unbound/unbound.conf.d "$override_directory"
# This is administrator-owned resolver policy. HomeKhelper can only write the exact included
# fragment; it cannot alter the listener, access control, root hints, DNSSEC, or recursion mode.
cat > "$unbound_main" <<'EOF'
server:
  interface: 127.0.0.1
  port: 53536
  access-control: 127.0.0.0/8 allow
  do-ip6: no
  do-udp: yes
  do-tcp: yes
include: "/etc/unbound/unbound.conf.d/homekhelper.conf"
EOF
: > "$unbound_include"
/usr/sbin/unbound-checkconf "$unbound_main"
systemctl restart unbound.service

printf '[Service]\nEnvironment=HOMEKHELPER_UNBOUND_RUNTIME=true\n' > "$override_file"
systemctl daemon-reload
systemctl restart homekhelperd.service
for attempt in 1 2 3 4 5; do
  curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
  if [ "$attempt" = 5 ]; then echo 'HomeKhelper did not become ready after enabling Unbound' >&2; exit 1; fi
  sleep 1
done

test -S /run/homekhelper/privileged.sock
systemctl is-active --quiet unbound.service
jar_login=$(curl --silent --show-error --cookie-jar "$jar" --header 'content-type: application/json' \
  --data "{\"username\":\"integration-admin\",\"password\":\"${HOMEKHELPER_VM_ADMIN_PASSWORD}\"}" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$jar_login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
post() { curl --fail-with-body --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" --header 'content-type: application/json' --data "$2" "http://127.0.0.1:9080/api/v1/plugins/$1"; }

plugins=$(curl --fail --silent --show-error --cookie "$jar" http://127.0.0.1:9080/api/v1/plugins)
printf '%s' "$plugins" | grep --quiet 'dns.unbound'
post 'dns.core/operations/upsert' '{"id":"vm-unbound-a","name":"home.unbound.vm.example.test","record_type":"A","value":"192.0.2.56","ttl_seconds":300}' >/dev/null
post 'dns.filter/operations/upsert_rule' '{"domain":"ads.unbound.vm.example.test","allow":false}' >/dev/null
post 'vpn.dns/operations/upsert' '{"id":"unbound-any","domain":"private.unbound.vm.example.test","resolvers":["100.64.0.53"],"transport":"any"}' >/dev/null
post 'vpn.dns/operations/upsert' '{"id":"unbound-wireguard","domain":"wg.unbound.vm.example.test","resolvers":["100.64.0.54"],"transport":"wireguard"}' >/dev/null
post 'dns.unbound/operations/apply' '{}' >/dev/null
grep --fixed-strings --quiet 'home.unbound.vm.example.test. IN A 192.0.2.56' "$unbound_include"
grep --fixed-strings --quiet 'local-zone: "ads.unbound.vm.example.test." always_nxdomain' "$unbound_include"
grep --fixed-strings --quiet 'name: "private.unbound.vm.example.test."' "$unbound_include"
if grep --fixed-strings --quiet 'wg.unbound.vm.example.test' "$unbound_include"; then
  echo 'transport-scoped WireGuard DNS intent leaked into local Unbound resolver' >&2
  exit 1
fi
systemctl is-active --quiet unbound.service
python3 - <<'PY'
import socket, struct

def query(name):
    packet = b'\x55\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b''.join(
        bytes([len(part)]) + part.encode() for part in name.split('.')) + b'\x00\x01\x00\x01'
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    sock.sendto(packet, ('127.0.0.1', 53536))
    return sock.recv(2048)

answer = query('home.unbound.vm.example.test')
answers = struct.unpack('!H', answer[6:8])[0]
if answers < 1 or not answer.endswith(b'\xc0\x00\x02\x38'):
    raise SystemExit('Unbound did not answer the managed A record')
blocked = query('ads.unbound.vm.example.test')
rcode = struct.unpack('!H', blocked[2:4])[0] & 0x000f
if rcode != 3:
    raise SystemExit(f'blocked DNS name did not return NXDOMAIN (rcode={rcode})')
PY
REMOTE

printf '%s\n' 'Unbound VM integration test passed.'
