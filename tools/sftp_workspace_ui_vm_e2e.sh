#!/usr/bin/env bash
# Run the authenticated browser workspace checks in a fresh disposable Debian guest.
# This exercises the SFTP backup renderer without Docker or host storage access.
set -Eeuo pipefail

: "${HOMEKHELPER_RUN_SFTP_WORKSPACE_UI_VM_E2E:?set to 1 to create the disposable VM}"
[[ $HOMEKHELPER_RUN_SFTP_WORKSPACE_UI_VM_E2E == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_RUN_SFTP_WORKSPACE_UI_VM_E2E must be 1' >&2
  exit 2
}

readonly repository_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly suffix="$(date +%s)-$$-$RANDOM"
readonly vm_name="homekhelper-sftp-ui-$suffix"
readonly vm_root="${HOMEKHELPER_SFTP_UI_VM_ROOT:-${TMPDIR:-/tmp}/$vm_name}"
readonly vm_port="${HOMEKHELPER_SFTP_UI_VM_SSH_PORT:-$((30000 + RANDOM % 25000))}"
admin_password="$(openssl rand -base64 36)"

if [[ -e $vm_root ]]; then
  printf 'Refusing to overwrite a preexisting disposable guest path: %s\n' "$vm_root" >&2
  exit 1
fi

cleanup() {
  local status=$? guest_pid command_line
  if [[ -s $vm_root/qemu.pid ]]; then
    guest_pid=$(<"$vm_root/qemu.pid")
    if [[ $guest_pid =~ ^[0-9]+$ && -r /proc/$guest_pid/cmdline ]]; then
      command_line=$(tr '\0' ' ' < "/proc/$guest_pid/cmdline")
      if [[ $command_line == *"$vm_root/homekhelper-debian13.qcow2"* ]]; then
        ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=yes \
          -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
          -p "$vm_port" root@127.0.0.1 'shutdown -h now' >/dev/null 2>&1 || true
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
  case "$vm_root" in
    /tmp/homekhelper-sftp-ui-*|/dev/shm/homekhelper-sftp-ui-*)
      rm -rf -- "$vm_root"
      ;;
    *)
      printf 'Refusing to remove unexpected VM directory: %s\n' "$vm_root" >&2
      ;;
  esac
  unset admin_password
  exit "$status"
}
trap cleanup EXIT

cd "$repository_root"
nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 \
  HOMEKHELPER_PROVISION_VM=1 \
  HOMEKHELPER_VM_ROOT="$vm_root" HOMEKHELPER_VM_NAME="$vm_name" \
  HOMEKHELPER_VM_HOSTNAME="$vm_name" HOMEKHELPER_VM_SSH_PORT="$vm_port" \
  tools/provision_debian13_vm.sh

nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 \
  HOMEKHELPER_VM_ROOT="$vm_root" HOMEKHELPER_VM_SSH_PORT="$vm_port" \
  tools/install_vm_e2e.sh

bootstrap_status=$(printf '%s\0' "$admin_password" | nice -n 19 taskset -c 2 ssh \
  -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -p "$vm_port" root@127.0.0.1 \
  'IFS= read -r -d "" password; payload=$(printf "%s" "$password" | python3 -c '\''import json,sys; print(json.dumps({"username":"integration-admin","display_name":"Disposable SFTP UI E2E Administrator","password":sys.stdin.read()}))'\''); curl --silent --output /dev/null --write-out "%{http_code}" --header "content-type: application/json" --data "$payload" http://127.0.0.1:9080/api/v1/auth/bootstrap')
[[ $bootstrap_status == 201 ]] || {
  printf 'Fresh guest administrator bootstrap failed with HTTP %s.\n' "$bootstrap_status" >&2
  exit 1
}

HOMEKHELPER_VM_ROOT="$vm_root" HOMEKHELPER_VM_SSH_PORT="$vm_port" \
  HOMEKHELPER_VM_ADMIN_PASSWORD="$admin_password" \
  nice -n 19 taskset -c 2 tools/ui_vm_e2e.sh

printf '%s\n' 'SFTP backup workspace browser VM E2E passed.'
