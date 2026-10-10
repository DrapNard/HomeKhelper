#!/usr/bin/env bash
# Exercise the Debian installer only in the disposable, loopback-only integration VM.
# This script never formats, repartitions, or mounts a filesystem.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"

require_disposable_vm() {
    if [[ ! -r $ssh_key || ! -r $ssh_known_hosts ]]; then
        printf '%s\n' "no provisioned disposable VM found at: $vm_root" >&2
        printf '%s\n' 'run `make vm-provision` first, or set HOMEKHELPER_VM_ROOT and HOMEKHELPER_VM_SSH_PORT for an existing disposable VM.' >&2
        exit 2
    fi
    if ! ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" true; then
        printf '%s\n' "the declared disposable VM is not reachable: $ssh_target:$ssh_port" >&2
        printf '%s\n' 'provision it again or select a reachable disposable VM; this test will not use a host machine.' >&2
        exit 2
    fi
}

require_disposable_vm

readonly artifact_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-install-artifacts.XXXXXX")
readonly artifact_name=$(basename "$artifact_root")
readonly remote_root='/tmp/homekhelper-installer-e2e'

cleanup() {
    rm -rf -- "$artifact_root"
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        "rm -rf -- '$remote_root'" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cargo build --workspace --locked
for binary in homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    install --mode 0755 "target/debug/$binary" "$artifact_root/$binary"
done

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "rm -rf -- '$remote_root' && install --directory --mode 0700 '$remote_root'"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    -r packaging "$artifact_root" "$ssh_target:$remote_root/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$remote_root' '$artifact_name'" <<'REMOTE'
set -euo pipefail
readonly root=$1
readonly artifacts="$root/$2"

# The VM root is ext4. A production installation must reject it before it makes changes.
if "$root/packaging/install-debian.sh" --artifacts "$artifacts" >"$root/refusal.log" 2>&1; then
    printf '%s\n' 'installer accepted an unsupported filesystem without an explicit development override' >&2
    exit 1
fi
grep --fixed-strings --quiet 'HomeKhelper managed state requires Btrfs' "$root/refusal.log"

"$root/packaging/install-debian.sh" --artifacts "$artifacts" \
    --allow-unsupported-filesystem --enable
systemctl is-active --quiet homekhelper-privileged.service
systemctl is-active --quiet homekhelperd.service
if systemctl is-active --quiet homekhelper-webdav.service; then
    printf '%s\n' 'WebDAV sidecar started without an installed share configuration' >&2
    exit 1
fi
test "$(systemctl show --property User --value homekhelperd.service)" = homekhelper
test "$(systemctl show --property Group --value homekhelperd.service)" = homekhelper
test "$(systemctl show --property User --value homekhelper-privileged.service)" = root
test -S /run/homekhelper/privileged.sock
test "$(stat --format '%a %U %G' /run/homekhelper/privileged.sock)" = '660 root homekhelper'

# Keep a real systemd evaluation around the checked-in settings. The helper necessarily carries
# more exposure than the unprivileged daemon, but a future unit edit must not silently undo the
# current sandbox baseline on the supported Debian release.
python3 - <<'PY'
import re
import subprocess

limits = {
    'homekhelperd.service': 2.0,
    # The privileged helper deliberately sees the host filesystem for the separately gated
    # files.host provider. Its typed protocol, peer-credential check, ACL and session elevation
    # are the confinement boundary; a namespace sandbox would make the advertised host view lie.
    'homekhelper-privileged.service': 6.0,
    'homekhelper-webdav.service': 4.0,
}
for unit, maximum in limits.items():
    output = subprocess.check_output(
        ['systemd-analyze', 'security', '--no-pager', unit], text=True
    )
    match = re.search(r'Overall exposure level for .+: ([0-9.]+)', output)
    if not match:
        raise SystemExit(f'could not determine systemd exposure for {unit}')
    actual = float(match.group(1))
    if actual > maximum:
        raise SystemExit(f'{unit} exposure {actual} exceeds {maximum}')
PY

# Root is intentionally not a valid helper client: the actual Linux peer-credential check must
# accept only the unprivileged daemon account even when filesystem permissions would permit root.
python3 - <<'PY'
import json
import socket

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    client.settimeout(2)
    client.connect('/run/homekhelper/privileged.sock')
    client.sendall(b'{}')
    response = json.loads(client.recv(4096))
message = response.get('rejected', {}).get('message', '')
if 'daemon account' not in message:
    raise SystemExit(f'unexpected privileged helper response: {response!r}')
PY

health=$(curl --fail --silent --show-error http://127.0.0.1:9080/api/v1/health)
printf '%s' "$health" | grep --fixed-strings --quiet '"status":"ok"'
printf '%s' "$health" | grep --fixed-strings --quiet '"snapshot_fs":"unsupported"'
REMOTE

printf '%s\n' 'Debian installer VM integration test passed.'
