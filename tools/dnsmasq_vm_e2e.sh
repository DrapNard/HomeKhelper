#!/usr/bin/env bash
# Exercise the dnsmasq provider only on the disposable loopback-only Debian VM. The temporary
# resolver uses 127.0.0.1:53535, never changes the VM's system resolver, and is removed on exit.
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
readonly override_file="$override_directory/dnsmasq-e2e.conf"
readonly dnsmasq_main='/etc/dnsmasq.conf'
readonly dnsmasq_include='/etc/dnsmasq.d/homekhelper.conf'
installed_dnsmasq=false
was_active=false
backup=$(mktemp)
cp --preserve=mode,ownership,timestamps "$dnsmasq_main" "$backup" 2>/dev/null || true
if systemctl is-active --quiet dnsmasq.service; then was_active=true; fi

jar=$(mktemp)
cleanup() {
  rm -f -- "$jar" "$override_file" "$dnsmasq_include"
  rmdir /etc/dnsmasq.d 2>/dev/null || true
  if [ -s "$backup" ]; then cp --preserve=mode,ownership,timestamps "$backup" "$dnsmasq_main"; else rm -f -- "$dnsmasq_main"; fi
  rm -f -- "$backup"
  systemctl daemon-reload
  if [ "$was_active" = true ]; then systemctl restart dnsmasq.service || true; else systemctl stop dnsmasq.service || true; fi
  systemctl restart homekhelperd.service || true
  if [ "$installed_dnsmasq" = true ]; then apt-get purge --yes --quiet dnsmasq || true; fi
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
if ! dpkg-query --show --showformat='${db:Status-Status}' dnsmasq 2>/dev/null | grep --quiet '^installed$'; then installed_dnsmasq=true; fi
apt-get install --yes --quiet dnsmasq
install --directory --mode 0755 /etc/dnsmasq.d "$override_directory"
# This is the administrator-owned baseline. HomeKhelper may only replace the explicitly loaded
# include, never listener or upstream policy in the base file.
cat > "$dnsmasq_main" <<'EOF'
port=53535
listen-address=127.0.0.1
bind-interfaces
no-resolv
no-hosts
conf-dir=/etc/dnsmasq.d,*.conf
EOF
/usr/sbin/dnsmasq --test --conf-file="$dnsmasq_main"
systemctl restart dnsmasq.service

printf '[Service]\nEnvironment=HOMEKHELPER_DNSMASQ_RUNTIME=true\n' > "$override_file"
systemctl daemon-reload
systemctl restart homekhelperd.service
for attempt in 1 2 3 4 5; do
  curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
  if [ "$attempt" = 5 ]; then echo 'HomeKhelper did not become ready after enabling dnsmasq' >&2; exit 1; fi
  sleep 1
done

test -S /run/homekhelper/privileged.sock
systemctl is-active --quiet dnsmasq.service
if ! jar_login=$(curl --silent --show-error --cookie-jar "$jar" --header 'content-type: application/json' \
  --data "{\"username\":\"integration-admin\",\"password\":\"${HOMEKHELPER_VM_ADMIN_PASSWORD}\"}" http://127.0.0.1:9080/api/v1/auth/login); then
  printf '%s\n' 'dnsmasq VM login request failed' >&2
  exit 1
fi
csrf=$(printf '%s' "$jar_login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
post() { curl --fail-with-body --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" --header 'content-type: application/json' --data "$2" "http://127.0.0.1:9080/api/v1/plugins/$1"; }

plugins=$(curl --fail --silent --show-error --cookie "$jar" http://127.0.0.1:9080/api/v1/plugins)
printf '%s' "$plugins" | grep --quiet 'dns.dnsmasq'
post 'dns.core/operations/upsert' '{"id":"vm-dns-a","name":"home.vm.example.test","record_type":"A","value":"192.0.2.55","ttl_seconds":300}' >/dev/null
post 'dns.filter/operations/upsert_rule' '{"domain":"ads.vm.example.test","allow":false}' >/dev/null
post 'dns.dnsmasq/operations/apply' '{}' >/dev/null
grep --fixed-strings --quiet 'address=/home.vm.example.test/192.0.2.55' "$dnsmasq_include"
grep --fixed-strings --quiet 'address=/ads.vm.example.test/' "$dnsmasq_include"
systemctl is-active --quiet dnsmasq.service
python3 - <<'PY'
import socket, struct

def query(name):
    packet = b'\x55\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b''.join(
        bytes([len(part)]) + part.encode() for part in name.split('.')) + b'\x00\x00\x01\x00\x01'
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    sock.sendto(packet, ('127.0.0.1', 53535))
    return sock.recv(2048)

answer = query('home.vm.example.test')
answers = struct.unpack('!H', answer[6:8])[0]
if answers < 1 or not answer.endswith(b'\xc0\x00\x02\x37'):
    raise SystemExit('dnsmasq did not answer the managed A record')
blocked = query('ads.vm.example.test')
rcode = struct.unpack('!H', blocked[2:4])[0] & 0x000f
if rcode != 3:
    raise SystemExit(f'blocked DNS name did not return NXDOMAIN (rcode={rcode})')
PY
REMOTE

printf '%s\n' 'dnsmasq VM integration test passed.'
