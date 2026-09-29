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
  /usr/sbin/ip route delete 198.18.0.2/32 dev lo 2>/dev/null || true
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

# The helper can atomically update only its own recorded interface.  The old address must be
# removed and the new listener/route state must become live.
update=$(printf '{"apply_wire_guard":{"interfaces":[{"name":"%s","addresses":["10.202.0.1/24"],"listen_port":51830,"private_key":"%s","peers":[{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["10.202.0.2/32"],"endpoint":null}]}]}}' "$interface" "$private_key")
printf '%s' "$update" | /usr/bin/homekhelper-privileged apply
/usr/sbin/ip -brief address show dev "$interface" | grep --quiet '10.202.0.1/24'
if /usr/sbin/ip -brief address show dev "$interface" | grep --quiet '10.201.0.1/24'; then
  echo 'WireGuard helper left the replaced address behind' >&2
  exit 1
fi
test "$(/usr/bin/wg show "$interface" listen-port)" = 51830
/usr/sbin/ip route show 10.202.0.2/32 dev "$interface" | grep --quiet '10.202.0.2'

# A route collision after the new WireGuard keys and address have been staged must restore the
# original in-memory configuration. The collision is local to this disposable VM and is removed
# by cleanup.
/usr/sbin/ip route add 198.18.0.2/32 dev lo
failed=$(printf '{"apply_wire_guard":{"interfaces":[{"name":"%s","addresses":["10.203.0.1/24"],"listen_port":51831,"private_key":"%s","peers":[{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["198.18.0.2/32"],"endpoint":null}]}]}}' "$interface" "$private_key")
if printf '%s' "$failed" | /usr/bin/homekhelper-privileged apply; then
  echo 'WireGuard helper unexpectedly accepted a route collision' >&2
  exit 1
fi
/usr/sbin/ip -brief address show dev "$interface" | grep --quiet '10.202.0.1/24'
test "$(/usr/bin/wg show "$interface" listen-port)" = 51830
/usr/sbin/ip route show 10.202.0.2/32 dev "$interface" | grep --quiet '10.202.0.2'

# A pre-existing interface that is not in the root-owned helper inventory is never taken over.
/usr/sbin/ip link add dev wg-external type wireguard
trap '/usr/sbin/ip link delete dev wg-external 2>/dev/null || true; cleanup' EXIT
external=$(printf '{"apply_wire_guard":{"interfaces":[{"name":"wg-external","addresses":["10.203.0.1/24"],"listen_port":51831,"private_key":"%s","peers":[{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["10.203.0.2/32"],"endpoint":null}]}]}}' "$private_key")
if printf '%s' "$external" | /usr/bin/homekhelper-privileged apply; then
  echo 'WireGuard helper unexpectedly took over an external interface' >&2
  exit 1
fi

# The removal request cannot target an interface which this helper did not create.
if printf '%s' '{"remove_wire_guard":{"names":["lo"]}}' | /usr/bin/homekhelper-privileged apply; then
  echo 'WireGuard helper unexpectedly accepted removal of an external interface' >&2
  exit 1
fi
REMOTE

printf '%s\n' 'WireGuard privileged apply VM integration test passed.'
