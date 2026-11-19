#!/usr/bin/env bash
# End-to-end optional WASM component path using a fresh Debian guest and systemd socket activation.
set -euo pipefail

[[ ${HOMEKHELPER_RUN_WASM_COMPONENT_VM_E2E:-0} == 1 ]] || {
    printf '%s\n' 'Set HOMEKHELPER_RUN_WASM_COMPONENT_VM_E2E=1 to run this disposable-VM test.' >&2
    exit 2
}

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly temporary_parent=${TMPDIR:-/var/tmp}
readonly temporary_root=$(mktemp -d "$temporary_parent/homekhelper-wasm-systemd-e2e.XXXXXXXX")
readonly vm_root="$temporary_root/vm"
readonly artifact_root="$temporary_root/artifacts"
readonly generation_root="$artifact_root/generation"
readonly source_plugin_root="$artifact_root/plugin"
readonly ssh_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
readonly ssh_key="$vm_root/id_ed25519"
readonly known_hosts="$vm_root/known_hosts"
readonly vm_target="root@127.0.0.1"
readonly remote_root='/tmp/homekhelper-wasm-systemd-e2e'
readonly signing_key="$artifact_root/generation-signing.key"

cpu2() { nice -n 19 taskset -c 2 "$@"; }

cleanup() {
    local status=$? vm_pid='' vm_args=''
    if [[ -f $vm_root/qemu.pid ]]; then
        vm_pid=$(<"$vm_root/qemu.pid")
        if [[ $vm_pid =~ ^[1-9][0-9]*$ ]] && kill -0 "$vm_pid" 2>/dev/null; then
            vm_args=$(ps -p "$vm_pid" -o args= 2>/dev/null || true)
            if [[ $vm_args == *"$vm_root/homekhelper-debian13.qcow2"* ]]; then
                kill "$vm_pid" 2>/dev/null || true
                for _ in {1..50}; do
                    kill -0 "$vm_pid" 2>/dev/null || break
                    sleep 0.1
                done
                kill -0 "$vm_pid" 2>/dev/null && kill -9 "$vm_pid" 2>/dev/null || true
            else
                printf '%s\n' 'Refusing to stop a QEMU process whose command line does not match the disposable guest.' >&2
                status=1
            fi
        fi
    fi
    if [[ -r $ssh_key && -r $known_hosts ]]; then
        ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=yes \
            -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" "$vm_target" \
            "rm -rf -- '$remote_root'" >/dev/null 2>&1 || true
    fi
    case "$temporary_root" in
        "$temporary_parent"/homekhelper-wasm-systemd-e2e.*)
            if [[ -d $temporary_root && ! -L $temporary_root ]]; then
                rm -rf -- "$temporary_root"
            fi
            ;;
        *)
            printf '%s\n' 'Refusing to remove an unexpected test temporary path.' >&2
            status=1
            ;;
    esac
    exit "$status"
}
trap cleanup EXIT

install --directory --mode 0700 "$artifact_root" "$source_plugin_root"
cpu2 cargo build --workspace --locked --offline --jobs 1
cpu2 cargo build --locked --offline --jobs 1 -p homekhelper-wasm-component-worker \
    --features worker --bin homekhelper-wasm-component-worker
cpu2 cargo build --release --locked --offline --jobs 1 -p homekhelperd
cpu2 cargo run --locked --offline --jobs 1 -p homekhelper-wasm-component-worker \
    --example systemd_e2e_component -- "$artifact_root/component.wasm"

cat > "$source_plugin_root/plugin.json" <<'PLUGIN'
{
  "format_version": 1,
  "id": "e2e.component",
  "name": "WASM Component systemd E2E",
  "version": "0.1.0",
  "kind": "wasm",
  "payload": "component.wasm",
  "export": "run",
  "invocation_abi_version": 2,
  "capabilities": []
}
PLUGIN
install --mode 0644 "$artifact_root/component.wasm" "$source_plugin_root/component.wasm"
cpu2 openssl rand -out "$signing_key" 32
cpu2 target/debug/corec build --output "$generation_root" \
    --daemon "$source_root/target/release/homekhelperd" \
    --signing-key "$signing_key" --plugin "$source_plugin_root/plugin.json"
generation_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' \
    "$generation_root/generation.json")
trusted_key=$(python3 -c \
    'import json,sys; print(json.load(open(sys.argv[1]))["signing_public_key"])' \
    "$generation_root/generation.json")
[[ $generation_id =~ ^[0-9a-f-]{36}$ && $trusted_key =~ ^[0-9a-f]{64}$ ]]

HOMEKHELPER_PROVISION_VM=1 HOMEKHELPER_VM_ROOT="$vm_root" \
    HOMEKHELPER_VM_NAME="hkwasm$(printf '%04x' $$)" HOMEKHELPER_VM_SSH_PORT="$ssh_port" \
    HOMEKHELPER_VM_DISK_SIZE=8G cpu2 "$source_root/tools/provision_debian13_vm.sh"

HOMEKHELPER_VM_ROOT="$vm_root" HOMEKHELPER_VM_SSH_PORT="$ssh_port" \
    HOMEKHELPER_BUILD_WASM_COMPONENT_WORKER=1 HOMEKHELPER_VM_REUSE_BUILD_ARTIFACTS=1 \
    cpu2 "$source_root/tools/install_vm_e2e.sh"

ssh_args=(
    -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port"
)
scp_args=(
    -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port"
)
cpu2 ssh-keyscan -T 5 -p "$ssh_port" 127.0.0.1 > "$known_hosts" 2>/dev/null
chmod 0600 "$known_hosts"
cpu2 ssh "${ssh_args[@]}" "$vm_target" \
    "install --directory --mode 0700 '$remote_root' && test ! -e '$remote_root/generation'"
cpu2 scp "${scp_args[@]}" -r "$generation_root" "$artifact_root/component.wasm" \
    "$source_root/tools/wasm_component_systemd_api_e2e.py" "$vm_target:$remote_root/"
cpu2 ssh "${ssh_args[@]}" "$vm_target" "bash -s -- '$generation_id' '$trusted_key'" <<'REMOTE'
set -Eeuo pipefail
readonly generation_id=$1
readonly trusted_key=$2
readonly generation_root=/var/lib/homekhelper-generations
readonly generation_directory="$generation_root/$generation_id"
test ! -e "$generation_root/current"
test ! -e "$generation_root/trusted-generation-public-key"
install --directory --owner root --group root --mode 0755 "$generation_root"
install --directory --owner root --group root --mode 0755 "$generation_directory"
cp -a /tmp/homekhelper-wasm-systemd-e2e/generation/. "$generation_directory/"
printf '%s\n' "$trusted_key" > "$generation_root/trusted-generation-public-key"
printf '%s\n' "$generation_id" > "$generation_root/current"
chmod 0644 "$generation_root/trusted-generation-public-key" "$generation_root/current"
systemctl is-active --quiet homekhelper-wasm-component-worker.socket
if systemctl is-active --quiet homekhelper-wasm-component-worker.service; then
  echo 'component worker unexpectedly started before the first invocation' >&2
  exit 1
fi
test "$(systemctl show --property User --value homekhelper-wasm-component-worker.service)" = homekhelper-wasm
systemctl restart homekhelperd.service
for attempt in {1..30}; do
  if curl --silent --fail --max-time 2 http://127.0.0.1:9080/api/v1/health | grep --quiet '"status":"ok"'; then
    break
  fi
  sleep 1
done
curl --silent --fail http://127.0.0.1:9080/api/v1/health | grep --quiet '"status":"ok"'
python3 /tmp/homekhelper-wasm-systemd-e2e/wasm_component_systemd_api_e2e.py
systemctl is-active --quiet homekhelper-wasm-component-worker.socket
systemctl is-active --quiet homekhelper-wasm-component-worker.service
REMOTE

printf '%s\n' 'Disposable Debian 13 daemon → systemd socket → WASM component worker E2E passed.'
