#!/usr/bin/env bash
# Run the isolated OpenVSCode helper lifecycle against Docker and Podman in a disposable Debian
# guest. This intentionally skips browser, proxy, and unrelated package setup.
set -Eeuo pipefail

: "${HOMEKHELPER_RUN_OPENVSCODE_RUNTIME_VM_E2E:?set to 1 to create the disposable test guest}"
[[ $HOMEKHELPER_RUN_OPENVSCODE_RUNTIME_VM_E2E == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_RUN_OPENVSCODE_RUNTIME_VM_E2E must be 1' >&2
  exit 2
}

readonly repository_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly suffix="$(date +%s)-$$-$RANDOM"
readonly vm_name="homekhelper-openvscode-$suffix"
readonly vm_root="${HOMEKHELPER_OPENVSCODE_VM_ROOT:-${TMPDIR:-/tmp}/$vm_name}"
readonly vm_port="${HOMEKHELPER_OPENVSCODE_VM_SSH_PORT:-$((30000 + RANDOM % 25000))}"
readonly requested_runtimes="${HOMEKHELPER_OPENVSCODE_TEST_RUNTIMES:-docker,podman}"

case "$requested_runtimes" in
  docker|podman|docker,podman|podman,docker) ;;
  *)
    printf '%s\n' 'HOMEKHELPER_OPENVSCODE_TEST_RUNTIMES must be docker, podman, docker,podman, or podman,docker.' >&2
    exit 2
    ;;
esac

case "$vm_root" in
  /tmp/homekhelper-openvscode-*|/dev/shm/homekhelper-openvscode-*) ;;
  *)
    printf 'Disposable VM root must use a dedicated /tmp or /dev/shm prefix: %s\n' "$vm_root" >&2
    exit 2
    ;;
esac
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
    /tmp/homekhelper-openvscode-*|/dev/shm/homekhelper-openvscode-*)
      rm -rf -- "$vm_root"
      ;;
    *)
      printf 'Refusing to remove unexpected VM directory: %s\n' "$vm_root" >&2
      ;;
  esac
  exit "$status"
}
trap cleanup EXIT

cd "$repository_root"
nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 HOMEKHELPER_PROVISION_VM=1 \
  HOMEKHELPER_VM_ROOT="$vm_root" HOMEKHELPER_VM_NAME="$vm_name" \
  HOMEKHELPER_VM_HOSTNAME="$vm_name" HOMEKHELPER_VM_SSH_PORT="$vm_port" \
  tools/provision_debian13_vm.sh

nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 \
  HOMEKHELPER_VM_ROOT="$vm_root" HOMEKHELPER_VM_SSH_PORT="$vm_port" \
  tools/install_vm_e2e.sh

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -p "$vm_port" root@127.0.0.1 \
  'export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 update --quiet; apt-get -o DPkg::Lock::Timeout=300 install --yes --quiet docker.io podman docker-registry; systemctl disable --now docker-registry || true; systemctl enable --now docker'

scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -P "$vm_port" tools/openvscode_runtime_vm_e2e.sh \
  "root@127.0.0.1:/tmp/homekhelper-openvscode-runtime-vm-e2e.sh"
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -p "$vm_port" root@127.0.0.1 \
  'install -d -m 0755 /tmp/homekhelper-openvscode-fixture'
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -P "$vm_port" tools/openvscode_runtime_inspect.py \
  "root@127.0.0.1:/tmp/homekhelper-openvscode-fixture/openvscode_runtime_inspect.py"

for runtime in ${requested_runtimes//,/ }; do
  printf 'Running isolated OpenVSCode runtime E2E in disposable Debian guest (%s).\n' "$runtime"
  nice -n 19 taskset -c 2 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
    -p "$vm_port" root@127.0.0.1 \
    "HOMEKHELPER_OPENVSCODE_E2E_RUNTIME='$runtime' bash /tmp/homekhelper-openvscode-runtime-vm-e2e.sh"
done

printf 'OpenVSCode runtime VM integration tests passed for %s.\n' "${requested_runtimes//,/ and }"
