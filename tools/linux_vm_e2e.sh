#!/usr/bin/env bash
# Run the non-destructive Linux integration baseline against the disposable Debian VM.
#
# This deliberately excludes formatting and Btrfs snapshot tests: those require an explicit test
# disk opt-in. Optional container and Tailnet suites are selected separately because they pull
# their own test images and alter only the disposable VM.
set -euo pipefail

: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"
readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13-v4}"
run_containers=false
run_tailnet=false
run_caddy=false
run_dnsmasq=false
run_wireguard_tunnel=false

usage() {
  printf '%s\n' 'usage: tools/linux_vm_e2e.sh [--containers] [--tailnet] [--caddy] [--dnsmasq] [--wireguard-tunnel]'
}

while (($#)); do
  case "$1" in
    --containers) run_containers=true ;;
    --tailnet) run_tailnet=true ;;
    --caddy) run_caddy=true ;;
    --dnsmasq) run_dnsmasq=true ;;
    --wireguard-tunnel) run_wireguard_tunnel=true ;;
    --help|-h) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done

run() {
  printf '\n==> %s\n' "$1"
  HOMEKHELPER_VM_ROOT="$vm_root" "$root_directory/tools/$1"
}

# Deploy first so every following check exercises exactly the checked-out source tree.
run install_vm_e2e.sh
run policy_vm_e2e.sh
run shares_vm_e2e.sh
run webdav_vm_e2e.sh
run vpn_dns_vm_e2e.sh
run nodes_vm_e2e.sh
run wireguard_vm_e2e.sh
run wireguard_apply_vm_e2e.sh
run openvpn_vm_e2e.sh
run ui_vm_e2e.sh

if "$run_containers"; then
  run docker_vm_e2e.sh
  run podman_vm_e2e.sh
  run container_ui_vm_e2e.sh
fi
if "$run_tailnet"; then
  run tailnet_vm_e2e.sh
fi
if "$run_caddy"; then
  run caddy_vm_e2e.sh
fi
if "$run_dnsmasq"; then
  run dnsmasq_vm_e2e.sh
fi
if "$run_wireguard_tunnel"; then
  # This suite provisions and removes its own pair of isolated QEMU guests. It is opt-in because
  # it is materially more expensive than the single-VM baseline.
  HOMEKHELPER_WIREGUARD_TUNNEL_PROVISION=1 "$root_directory/tools/wireguard_tunnel_vm_e2e.sh"
fi

printf '%s\n' 'Linux VM integration baseline passed.'
