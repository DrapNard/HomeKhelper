#!/usr/bin/env bash
# Verify the typed privileged WireGuard apply path on the disposable VM. It only creates an
# isolated test interface and always removes it; no host disk or external network is touched.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13-v4}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" root@127.0.0.1 \
    'bash -s' <<'REMOTE'
set -euo pipefail
readonly interface='wg-hkh-e2e'
cleanup() {
  /usr/sbin/ip link delete dev "$interface" 2>/dev/null || true
  sed -i "/^${interface}$/d" /var/lib/homekhelper/privileged-wireguard-interfaces 2>/dev/null || true
}
trap cleanup EXIT

apt-get update --quiet
apt-get install --yes --quiet wireguard-tools
private_key=$(/usr/bin/wg genkey)
request=$(printf '{"apply_wire_guard":{"interfaces":[{"name":"%s","addresses":["10.201.0.1/24"],"listen_port":51829,"private_key":"%s","peers":[{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["10.201.0.2/32"],"endpoint":null}]}]}}' "$interface" "$private_key")
printf '%s' "$request" | /usr/bin/homekhelper-privileged apply
/usr/bin/wg show "$interface" >/dev/null
/usr/sbin/ip -brief address show dev "$interface" | grep --quiet '10.201.0.1/24'
/usr/sbin/ip route show 10.201.0.2/32 dev "$interface" | grep --quiet '10.201.0.2'

# An existing interface is never taken over or reconfigured by HomeKhelper.
if printf '%s' "$request" | /usr/bin/homekhelper-privileged apply; then
  echo 'WireGuard helper unexpectedly took over an existing interface' >&2
  exit 1
fi

# The removal request cannot target an interface which this helper did not create.
if printf '%s' '{"remove_wire_guard":{"names":["lo"]}}' | /usr/bin/homekhelper-privileged apply; then
  echo 'WireGuard helper unexpectedly accepted removal of an external interface' >&2
  exit 1
fi
REMOTE

printf '%s\n' 'WireGuard privileged apply VM integration test passed.'
