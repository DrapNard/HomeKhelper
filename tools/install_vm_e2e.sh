#!/usr/bin/env bash
# Exercise the Debian installer only in the disposable, loopback-only integration VM.
# This script never formats, repartitions, or mounts a filesystem.
set -euo pipefail

readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-/tmp/homekhelper-debian13/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-/tmp/homekhelper-debian13/known_hosts}"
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
    homekhelper-generation-resolver homectl; do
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
test "$(systemctl show --property User --value homekhelperd.service)" = homekhelper
test "$(systemctl show --property Group --value homekhelperd.service)" = homekhelper
test "$(systemctl show --property User --value homekhelper-privileged.service)" = root
test -S /run/homekhelper/privileged.sock
test "$(stat --format '%a %U %G' /run/homekhelper/privileged.sock)" = '660 root homekhelper'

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
