#!/usr/bin/env bash
# Provision a fresh, loopback-only Debian guest and exercise Docker/Podman app edits through the
# real browser and Caddy provider. The test creates a random guest-only admin secret transiently;
# it never reads a host account password or changes host routes, firewall rules, bridges, listeners,
# or proxy configuration.
set -euo pipefail

: "${HOMEKHELPER_RUN_CONTAINER_CADDY_VM_E2E:?set to 1 to create the disposable test guest}"
[[ $HOMEKHELPER_RUN_CONTAINER_CADDY_VM_E2E == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_RUN_CONTAINER_CADDY_VM_E2E must be 1' >&2
  exit 2
}

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly suffix="$(date +%s)-$$-$RANDOM"
readonly default_vm_root="${TMPDIR:-/tmp}/homekhelper-container-caddy-$suffix"
readonly vm_root="${HOMEKHELPER_CONTAINER_CADDY_VM_ROOT:-$default_vm_root}"
readonly vm_name="homekhelper-caddy-$suffix"
readonly provision_log="${TMPDIR:-/tmp}/homekhelper-container-caddy-provision-$suffix.log"
vm_ssh_port=''
keep_failed_vm="${HOMEKHELPER_KEEP_FAILED_VM:-0}"
[[ $keep_failed_vm == 0 || $keep_failed_vm == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_KEEP_FAILED_VM must be 0 or 1' >&2
  exit 2
}
if [[ -e $vm_root ]]; then
  printf '%s\n' 'Refusing to overwrite a preexisting disposable guest path.' >&2
  exit 1
fi

cleanup() {
  local status=$? guest_pid command_line
  if (( status != 0 )) && [[ $keep_failed_vm == 1 && -s $vm_root/qemu.pid ]]; then
    printf 'Preserving failed disposable VM at %s (SSH port %s) for diagnosis.\n' \
      "$vm_root" "$vm_ssh_port" >&2
    rm -f -- "$provision_log"
    unset admin_password
    exit "$status"
  fi
  if [[ -s $vm_root/qemu.pid ]]; then
    guest_pid=$(<"$vm_root/qemu.pid")
    if [[ $guest_pid =~ ^[0-9]+$ && -r /proc/$guest_pid/cmdline ]]; then
      command_line=$(tr '\0' ' ' < "/proc/$guest_pid/cmdline")
      if [[ $command_line == *"$vm_root/homekhelper-debian13.qcow2"* ]]; then
        ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=yes \
          -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
          -p "$vm_ssh_port" root@127.0.0.1 'shutdown -h now' >/dev/null 2>&1 || true
        for _ in $(seq 1 20); do
          kill -0 "$guest_pid" 2>/dev/null || break
          sleep 1
        done
        if kill -0 "$guest_pid" 2>/dev/null; then
          kill "$guest_pid" 2>/dev/null || true
        fi
      fi
    fi
  fi
  rm -rf -- "$vm_root"
  rm -f -- "$provision_log"
  unset admin_password
  exit "$status"
}
trap cleanup EXIT

cd "$root_directory"
provisioned=false
for attempt in 1 2 3; do
  vm_ssh_port=$((30000 + RANDOM % 30000))
  provision_status=0
  nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 \
    HOMEKHELPER_PROVISION_VM=1 HOMEKHELPER_VM_ROOT="$vm_root" \
    HOMEKHELPER_VM_NAME="$vm_name" HOMEKHELPER_VM_HOSTNAME="$vm_name" \
    HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" tools/provision_debian13_vm.sh \
    > "$provision_log" 2>&1 || provision_status=$?
  if [[ $provision_status == 0 ]]; then
    cat "$provision_log"
    provisioned=true
    break
  fi
  if [[ -e $vm_root ]] || ! rg --quiet --ignore-case \
      'could not set up host forwarding rule|address already in use|failed to bind' "$provision_log"; then
    cat "$provision_log" >&2
    exit "$provision_status"
  fi
  printf 'QEMU loopback SSH port was occupied; retrying with a different port (%s/3).\n' "$attempt" >&2
done
if [[ $provisioned != true ]]; then
  cat "$provision_log" >&2
  printf '%s\n' 'Could not reserve a loopback SSH forwarding port for the disposable guest.' >&2
  exit 1
fi

nice -n 19 taskset -c 2 env -u HOMEKHELPER_SIGNED_CANDIDATE_DIR \
  CARGO_BUILD_JOBS=1 HOMEKHELPER_VM_ROOT="$vm_root" \
  HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" tools/install_vm_e2e.sh

# The firewall fixture targets only its reserved guest addresses and removes its test rule on
# exit. It runs before the Caddy/runtime browser tests in the same disposable guest.
nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 \
  HOMEKHELPER_VM_ROOT="$vm_root" HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" \
  tools/external_firewall_vm_e2e.sh

admin_password=$(openssl rand -base64 36)
bootstrap_result=$(printf '%s\0' "$admin_password" | ssh -F /dev/null -o BatchMode=yes \
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$vm_root/known_hosts" \
  -i "$vm_root/id_ed25519" -p "$vm_ssh_port" root@127.0.0.1 \
  'IFS= read -r -d "" password; payload=$(printf "%s" "$password" | python3 -c '\''import json,sys; print(json.dumps({"username":"integration-admin","display_name":"Disposable Caddy E2E Administrator","password":sys.stdin.read()}))'\''); status=$(curl --silent --output /dev/null --write-out "%{http_code}" --header "content-type: application/json" --data "$payload" http://127.0.0.1:9080/api/v1/auth/bootstrap); printf "%s\n" "$status"')
[[ $bootstrap_result == 201 ]] || {
  printf 'Fresh guest administrator bootstrap failed with status %s.\n' "$bootstrap_result" >&2
  exit 1
}

for runtime in docker podman; do
  printf 'Running live Caddy app-port edit E2E on disposable guest (%s).\n' "$runtime"
  (
    export HOMEKHELPER_VM_ROOT="$vm_root"
    export HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port"
    export HOMEKHELPER_VM_ADMIN_PASSWORD="$admin_password"
    export HOMEKHELPER_UI_CONTAINER_RUNTIME="$runtime"
    nice -n 19 taskset -c 2 tools/container_ui_vm_e2e.sh
  )
done
nice -n 19 taskset -c 2 scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -P "$vm_ssh_port" tools/openvscode_runtime_vm_e2e.sh \
  "root@127.0.0.1:/tmp/homekhelper-openvscode-runtime-vm-e2e.sh"
nice -n 19 taskset -c 2 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -p "$vm_ssh_port" root@127.0.0.1 \
  'HOMEKHELPER_OPENVSCODE_E2E_RUNTIME=docker bash /tmp/homekhelper-openvscode-runtime-vm-e2e.sh'
nice -n 19 taskset -c 2 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -p "$vm_ssh_port" root@127.0.0.1 \
  'HOMEKHELPER_OPENVSCODE_E2E_RUNTIME=podman bash /tmp/homekhelper-openvscode-runtime-vm-e2e.sh'
nice -n 19 taskset -c 2 scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -P "$vm_ssh_port" tools/openvscode_browser_vm_e2e.py tools/ui_browser_vm_e2e.py \
  "root@127.0.0.1:/tmp/"
for runtime in docker podman; do
  printf 'Running full OpenVSCode API/browser/idle E2E on disposable guest (%s).\n' "$runtime"
  {
    printf '%s\0' "$admin_password"
    cat tools/openvscode_full_vm_e2e.sh
  } | nice -n 19 taskset -c 2 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
    -p "$vm_ssh_port" root@127.0.0.1 \
    "HOMEKHELPER_OPENVSCODE_E2E_RUNTIME='$runtime' bash -c 'IFS= read -r -d \"\" HOMEKHELPER_OPENVSCODE_E2E_PASSWORD; export HOMEKHELPER_OPENVSCODE_E2E_PASSWORD; exec bash -s'"
done
unset admin_password

printf '%s\n' 'Disposable Docker/Podman Caddy, OpenVSCode helper, API, browser, and idle lifecycle E2Es passed.'
