#!/usr/bin/env bash
# Exercise signed Btrfs-backed generation activation and automatic rollback in the disposable VM.
set -euo pipefail

: "${HOMEKHELPER_RUN_GENERATION_VM_E2E:?set to 1 to run the disposable generation VM test}"
[[ $HOMEKHELPER_RUN_GENERATION_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_GENERATION_VM_E2E must be 1' >&2
    exit 2
}

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly btrfs_device="${HOMEKHELPER_BTRFS_VM_DEVICE:?set to the dedicated disposable VM disk}"
readonly artifact_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-generation-artifacts.XXXXXX")
readonly artifact_name=$(basename "$artifact_root")
readonly remote_root='/tmp/homekhelper-generation-e2e'

[[ $btrfs_device =~ ^/dev/[A-Za-z0-9._-]+$ ]] || {
    printf '%s\n' 'HOMEKHELPER_BTRFS_VM_DEVICE must be a simple /dev device path' >&2
    exit 2
}

cleanup() {
    rm -rf -- "$artifact_root"
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        "rm -rf -- '$remote_root'" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cargo build --release --locked -p homekhelperd
cargo build --locked -p corec
install --directory --mode 0755 "$artifact_root/target/release" "$artifact_root/web"
install --mode 0755 target/release/homekhelperd "$artifact_root/target/release/homekhelperd"
install --mode 0755 target/debug/corec "$artifact_root/corec"
install --mode 0644 Cargo.toml "$artifact_root/Cargo.toml"
cp -R web/. "$artifact_root/web/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "rm -rf -- '$remote_root' && install --directory --mode 0755 '$remote_root'"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    -r "$artifact_root" "$ssh_target:$remote_root/$artifact_name"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$remote_root/$artifact_name' '$btrfs_device'" <<'REMOTE'
set -euo pipefail

readonly artifacts=$1
readonly device=$2
readonly mount_root=/mnt/homekhelper-generation-e2e
readonly generation_root="$mount_root/generations"
readonly state_subvolume="$mount_root/state"
readonly override=/etc/systemd/system/homekhelperd.service.d/homekhelper-generation-e2e.conf
mounted=false
override_installed=false

cleanup() {
  status=$?
  systemctl stop homekhelperd.service >/dev/null 2>&1 || true
  if [ "$override_installed" = true ]; then
    rm -f -- "$override"
    systemctl daemon-reload
  fi
  if [ "$mounted" = true ]; then
    rm -rf -- "$generation_root"
    btrfs subvolume delete "$state_subvolume" >/dev/null 2>&1 || true
    umount "$mount_root" >/dev/null 2>&1 || true
  fi
  systemctl start homekhelperd.service >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT

command -v btrfs >/dev/null
test "$(lsblk --nodeps --noheadings --output TYPE "$device" | tr -d '[:space:]')" = disk
test -z "$(lsblk --noheadings --output MOUNTPOINT "$device" | tr -d '[:space:]')"
root_source=$(findmnt --noheadings --output SOURCE --target / | tr -d '[:space:]')
root_disk=$(lsblk --noheadings --output PKNAME "$root_source" | tr -d '[:space:]')
test "$(basename "$device")" != "$root_disk"

install --directory --mode 0755 "$mount_root"
mount "$device" "$mount_root"
mounted=true
btrfs subvolume create "$state_subvolume" >/dev/null
install --directory --owner homekhelper --group homekhelper --mode 0700 "$state_subvolume/shares"
chown homekhelper:homekhelper "$state_subvolume"
install --directory --mode 0755 "$generation_root"

install --directory --mode 0755 /etc/systemd/system/homekhelperd.service.d
cat > "$override" <<EOF
[Service]
Environment=HOMEKHELPER_STATE_PATH=$state_subvolume/homekhelper.db HOMEKHELPER_MANAGED_SHARE_ROOT=$state_subvolume/shares
ReadWritePaths=$state_subvolume
ExecStartPre=
ExecStartPre=+/usr/bin/homekhelper-generation-resolver --generation-root $generation_root
ExecStart=
ExecStart=/usr/bin/homekhelper-generation-resolver --generation-root $generation_root --execute
EOF
override_installed=true
systemctl daemon-reload
systemctl restart homekhelperd.service
systemctl is-active --quiet homekhelperd.service
printf '%s\n' 'started package daemon with isolated Btrfs state'

signing_key="$artifacts/signing.key"
openssl rand -out "$signing_key" 32
mkdir "$artifacts/generation-one" "$artifacts/generation-two"
mkdir "$artifacts/migrations"
cat > "$artifacts/migrations/001-generation-one.json" <<'EOF'
{
  "format_version": 1,
  "id": "e2e-generation-one-default",
  "operations": [
    {
      "op": "set_if_absent",
      "namespace": "generation-e2e",
      "key": "first",
      "value": "committed"
    }
  ]
}
EOF
cat > "$artifacts/migrations/002-generation-two.json" <<'EOF'
{
  "format_version": 1,
  "id": "e2e-generation-two-temporary",
  "operations": [
    {
      "op": "set_if_absent",
      "namespace": "generation-e2e",
      "key": "second",
      "value": "must-rollback"
    }
  ]
}
EOF
(
  cd "$artifacts"
  ./corec build --output generation-one --signing-key "$signing_key" \
    --migration migrations/001-generation-one.json >/dev/null
  ./corec build --output generation-two --signing-key "$signing_key" \
    --migration migrations/002-generation-two.json >/dev/null
)
public_key="$artifacts/trusted.public"
python3 - "$artifacts/generation-one/generation.json" "$public_key" <<'PY'
import json
import sys
manifest = json.load(open(sys.argv[1], encoding='utf-8'))
open(sys.argv[2], 'w', encoding='ascii').write(manifest['signing_public_key'] + '\n')
PY
first_id=$(python3 - "$artifacts/generation-one/generation.json" <<'PY'
import json
import sys
print(json.load(open(sys.argv[1], encoding='utf-8'))['id'])
PY
)
second_id=$(python3 - "$artifacts/generation-two/generation.json" <<'PY'
import json
import sys
print(json.load(open(sys.argv[1], encoding='utf-8'))['id'])
PY
)

"$artifacts/corec" install "$artifacts/generation-one" --root "$generation_root" \
  --trusted-public-key "$public_key" >/dev/null
"$artifacts/corec" install "$artifacts/generation-two" --root "$generation_root" \
  --trusted-public-key "$public_key" >/dev/null
printf '%s\n' 'installed two signed immutable generations'

# A healthy activation selects an immutable signed generation and removes its state snapshot.
"$artifacts/corec" activate-systemd "$first_id" --root "$generation_root" \
  --state-subvolume "$state_subvolume" --managed-parent "$mount_root" \
  --snapshot-dir snapshots >/dev/null
test "$(cat "$generation_root/current")" = "$first_id"
systemctl is-active --quiet homekhelperd.service
curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null
python3 - "$state_subvolume/homekhelper.db" <<'PY'
import sqlite3
import sys
connection = sqlite3.connect(sys.argv[1])
assert connection.execute(
    "SELECT value FROM kv WHERE namespace='generation-e2e' AND key='first'"
).fetchone() == ('committed',)
assert connection.execute(
    "SELECT value FROM kv WHERE namespace='generation-e2e' AND key='second'"
).fetchone() is None
PY
printf '%s\n' 'activated and health-checked the first signed generation'

# A valid replacement whose deliberately wrong loopback health port cannot pass must restore the
# selected pointer and Btrfs state, then restart the previously healthy generation.
if "$artifacts/corec" activate-systemd "$second_id" --root "$generation_root" \
  --state-subvolume "$state_subvolume" --managed-parent "$mount_root" \
  --snapshot-dir snapshots --health-url http://127.0.0.1:19081/api/v1/health >"$artifacts/failure.log" 2>&1; then
  printf '%s\n' 'activation unexpectedly passed an unreachable health endpoint' >&2
  exit 1
fi
grep --fixed-strings --quiet 'rolled back' "$artifacts/failure.log"
test "$(cat "$generation_root/current")" = "$first_id"
test ! -e "$generation_root/previous"
python3 - "$state_subvolume/homekhelper.db" <<'PY'
import sqlite3
import sys
connection = sqlite3.connect(sys.argv[1])
assert connection.execute(
    "SELECT value FROM kv WHERE namespace='generation-e2e' AND key='first'"
).fetchone() == ('committed',)
assert connection.execute(
    "SELECT value FROM kv WHERE namespace='generation-e2e' AND key='second'"
).fetchone() is None
PY
systemctl is-active --quiet homekhelperd.service
for _ in $(seq 1 30); do
  if curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null; then
    break
  fi
  sleep 1
done
curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null
printf '%s\n' 'rolled back failed generation and restored the healthy generation'
REMOTE

printf '%s\n' 'Signed generation activation and rollback VM integration test passed.'
