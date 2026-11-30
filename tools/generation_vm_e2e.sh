#!/usr/bin/env bash
# Exercise signed Btrfs-backed generation activation and automatic rollback in the disposable VM.
set -euo pipefail

: "${HOMEKHELPER_RUN_GENERATION_VM_E2E:?set to 1 to run the disposable generation VM test}"
[[ $HOMEKHELPER_RUN_GENERATION_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_GENERATION_VM_E2E must be 1' >&2
    exit 2
}

: "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set the directory containing the signed release candidate}"
: "${HOMEKHELPER_CANDIDATE_SHA256:?set the release-record SHA-256 of candidate-artifact.tar}"
[[ $HOMEKHELPER_CANDIDATE_SHA256 =~ ^[a-f0-9]{64}$ ]] || {
    printf '%s\n' 'HOMEKHELPER_CANDIDATE_SHA256 must be a 64-character lowercase SHA-256 digest' >&2
    exit 2
}
readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly candidate_directory=$(realpath -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR")
[[ -d $candidate_directory && ! -L $HOMEKHELPER_SIGNED_CANDIDATE_DIR ]] || {
    printf '%s\n' 'signed candidate directory must be a real directory, not a symlink' >&2
    exit 2
}
for evidence_file in candidate-artifact.tar candidate-artifact.manifest \
    candidate-artifact.pub.pem candidate-artifact.sig artifacts.sha256 candidate-package.sha256; do
    [[ -f $candidate_directory/$evidence_file && ! -L $candidate_directory/$evidence_file ]] || {
        printf 'signed candidate evidence is missing or unsafe: %s\n' "$evidence_file" >&2
        exit 2
    }
done
"$source_root/tools/candidate_artifact.sh" verify "$candidate_directory"
readonly actual_candidate_sha256=$(sha256sum -- "$candidate_directory/candidate-artifact.tar" | cut -d ' ' -f1)
[[ $actual_candidate_sha256 == "$HOMEKHELPER_CANDIDATE_SHA256" ]] || {
    printf 'signed candidate digest does not match the release record\n  expected: %s\n  actual:   %s\n' \
        "$HOMEKHELPER_CANDIDATE_SHA256" "$actual_candidate_sha256" >&2
    exit 1
}
: "${HOMEKHELPER_VM_ROOT:?set to the root of the already-running disposable Debian 13 QEMU VM}"
readonly vm_root=$(realpath -- "$HOMEKHELPER_VM_ROOT")
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly btrfs_device="${HOMEKHELPER_BTRFS_VM_DEVICE:?set to the dedicated disposable VM disk}"
readonly remote_root='/tmp/homekhelper-generation-e2e'

[[ $btrfs_device == /dev/vdb ]] || {
    printf '%s\n' 'refusing disk operations unless HOMEKHELPER_BTRFS_VM_DEVICE is the provisioned guest-only /dev/vdb' >&2
    exit 2
}
[[ -f $vm_root/qemu.pid && -f $vm_root/btrfs-test.qcow2 && -f $vm_root/homekhelper-debian13.qcow2 ]] || {
    printf '%s\n' 'refusing disk operations: VM root must contain the running disposable guest and its dedicated Btrfs QCOW2' >&2
    exit 2
}
readonly qemu_pid=$(cat "$vm_root/qemu.pid")
[[ $qemu_pid =~ ^[0-9]+$ ]] && kill -0 "$qemu_pid" 2>/dev/null || {
    printf '%s\n' 'refusing to test: the disposable Debian VM is not running' >&2
    exit 2
}
readonly qemu_exe=$(readlink -f "/proc/$qemu_pid/exe" 2>/dev/null || true)
[[ $qemu_exe == */qemu-system-* ]] || {
    printf '%s\n' 'refusing disk operations: VM pid is not a QEMU system process' >&2
    exit 2
}
python3 - "$qemu_pid" "$vm_root" <<'PY'
import json
import os
import subprocess
import sys

pid, vm_root = sys.argv[1], os.path.realpath(sys.argv[2])
argv = open(f"/proc/{pid}/cmdline", "rb").read().decode().rstrip("\0").split("\0")
drives = [argv[index + 1] for index, value in enumerate(argv[:-1]) if value == "-drive"]
expected_qcow = {
    os.path.realpath(os.path.join(vm_root, "homekhelper-debian13.qcow2")),
    os.path.realpath(os.path.join(vm_root, "btrfs-test.qcow2")),
}
expected_seed = os.path.realpath(os.path.join(vm_root, "seed.iso"))
actual_qcow = set()
seed_drives = 0
for drive in drives:
    fields = dict(part.split("=", 1) for part in drive.split(",") if "=" in part)
    file_path = os.path.realpath(fields["file"]) if "file" in fields else None
    if fields.get("format") == "qcow2" and file_path is not None:
        actual_qcow.add(file_path)
    elif (
        file_path == expected_seed
        and fields.get("media") == "cdrom"
        and fields.get("readonly") == "on"
        and "format" not in fields
    ):
        seed_drives += 1
    else:
        raise SystemExit("refusing disk operations: QEMU has an unexpected or writable block drive")
if len(drives) != 3 or actual_qcow != expected_qcow or seed_drives != 1:
    raise SystemExit("refusing disk operations: QEMU must attach exactly the disposable system and Btrfs QCOW2 images")

image_path = os.path.join(vm_root, "btrfs-test.qcow2")
image = json.loads(
    subprocess.check_output(
        ["qemu-img", "info", "--force-share", "--output=json", image_path]
    )
)
if image.get("format") != "qcow2" or image.get("backing-filename"):
    raise SystemExit("refusing disk operations: Btrfs test disk must be a standalone QCOW2")
PY
readonly available_kib=$(df -Pk "$PWD" | awk 'NR == 2 { print $4 }')
[[ $available_kib =~ ^[0-9]+$ ]] && ((available_kib >= 8 * 1024 * 1024)) || {
    printf '%s\n' 'refusing test: at least 8 GiB free space is required for build artifacts and disposable VM writes' >&2
    exit 2
}
[[ -r $ssh_key && -r $ssh_known_hosts ]] || {
    printf '%s\n' 'refusing test: VM SSH key and pinned known-hosts file are required' >&2
    exit 2
}

readonly artifact_root=$(mktemp -d "${TMPDIR:-/var/tmp}/homekhelper-generation-artifacts.XXXXXX")
readonly release_archive="${artifact_root}.tar.gz"
readonly release_checksum="${release_archive}.sha256"

cleanup() {
    rm -rf -- "$artifact_root" "$release_archive" "$release_checksum"
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        "rm -rf -- '$remote_root'" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Use the exact daemon and compiler covered by the signed candidate digest. The guest receives no
# source tree and does not compile; the test-only key below signs only its synthetic generation
# manifests so activation/rollback can be tested without exposing the release signing key.
install --directory --mode 0755 "$artifact_root/target/release"
tar --extract --to-stdout --file "$candidate_directory/candidate-artifact.tar" \
    -- target/release/homekhelperd > "$artifact_root/target/release/homekhelperd"
tar --extract --to-stdout --file "$candidate_directory/candidate-artifact.tar" \
    -- target/debug/corec > "$artifact_root/corec"
tar --extract --file "$candidate_directory/candidate-artifact.tar" \
    --directory "$artifact_root" -- web
chmod 0755 "$artifact_root/target/release/homekhelperd" "$artifact_root/corec"
printf '%s\n' "$actual_candidate_sha256" > "$artifact_root/candidate-artifact.sha256"

# Build the two signed releases before transfer.  The VM must receive only immutable release
# payloads: it neither has this source tree nor runs Cargo.  This prevents the gate from merely
# proving that a checkout can be rebuilt on the target host.
signing_key="$artifact_root/signing.key"
openssl rand -out "$signing_key" 32
mkdir "$artifact_root/generation-one" "$artifact_root/generation-two" "$artifact_root/migrations"
cat > "$artifact_root/migrations/001-generation-one.json" <<'EOF'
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
cat > "$artifact_root/migrations/002-generation-two.json" <<'EOF'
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
    cd -- "$artifact_root"
    ./corec build --output "$artifact_root/generation-one" --signing-key "$signing_key" \
        --migration "$artifact_root/migrations/001-generation-one.json" >/dev/null
    ./corec build --output "$artifact_root/generation-two" --signing-key "$signing_key" \
        --migration "$artifact_root/migrations/002-generation-two.json" >/dev/null
)
python3 - "$artifact_root/generation-one/generation.json" "$artifact_root/trusted.public" <<'PY'
import json
import sys

manifest = json.load(open(sys.argv[1], encoding="utf-8"))
open(sys.argv[2], "w", encoding="ascii").write(manifest["signing_public_key"] + "\n")
PY

# The archive is the release boundary: a separately transferred digest is verified before the
# VM extracts anything.  Excluding `signing.key` is intentional; an installed host receives only
# public trust material and already-signed generations.
tar --create --gzip --file "$release_archive" --directory "$artifact_root" \
    candidate-artifact.sha256 corec generation-one generation-two trusted.public
(
    cd "$(dirname "$release_archive")"
    sha256sum "$(basename "$release_archive")" > "$release_checksum"
)

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "rm -rf -- '$remote_root' && install --directory --mode 0755 '$remote_root'"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$release_archive" "$release_checksum" "$ssh_target:$remote_root/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$remote_root' '$btrfs_device' '$(basename "$release_archive")' '$(basename "$release_checksum")'" <<'REMOTE'
set -euo pipefail

readonly transfer_root=$1
readonly device=$2
readonly archive_name=$3
readonly checksum_name=$4
readonly archive="$transfer_root/$archive_name"
readonly checksum="$transfer_root/$checksum_name"
readonly artifacts="$transfer_root/release"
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

# Do this before touching the Btrfs test disk.  A bad release archive must be rejected without
# creating a generation root, modifying managed state, or starting a candidate daemon.
test -f "$archive" && test -f "$checksum"
(
  cd "$transfer_root"
  sha256sum --check --status "$(basename "$checksum")"
)
# A release archive is rejected before extraction when its bytes no longer match the separately
# transferred digest. Keep this check in the VM: a host-side check cannot prove the receiver
# validates what it actually received.
corrupt_archive="$transfer_root/corrupt-release.tar.gz"
corrupt_checksum="$transfer_root/corrupt-release.tar.gz.sha256"
cp -- "$archive" "$corrupt_archive"
printf x | dd of="$corrupt_archive" bs=1 seek=32 conv=notrunc status=none
awk '{ print $1 "  corrupt-release.tar.gz" }' "$checksum" > "$corrupt_checksum"
if (
  cd "$transfer_root"
  sha256sum --check --status "$(basename "$corrupt_checksum")"
); then
  printf '%s\n' 'tampered release archive unexpectedly passed its digest check' >&2
  exit 1
fi
rm -f -- "$corrupt_archive" "$corrupt_checksum"
install --directory --mode 0700 "$artifacts"
tar --extract --gzip --file "$archive" --directory "$artifacts" --no-same-owner --no-same-permissions
test ! -e "$artifacts/Cargo.toml"
test ! -e "$artifacts/signing.key"
test -x "$artifacts/corec"
candidate_sha256=$(cat "$artifacts/candidate-artifact.sha256")
[[ $candidate_sha256 =~ ^[a-f0-9]{64}$ ]]
printf '%s\n' 'verified and unpacked immutable release archive without source or signing key'

test "$(lsblk --nodeps --noheadings --output TYPE "$device" | tr -d '[:space:]')" = disk
test -z "$(lsblk --noheadings --output MOUNTPOINT "$device" | tr -d '[:space:]')"
command -v btrfs >/dev/null || {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update --quiet
  apt-get install --yes --quiet btrfs-progs
}
command -v btrfs >/dev/null
root_source=$(findmnt --noheadings --output SOURCE --target / | tr -d '[:space:]')
# findmnt appends a Btrfs subvolume suffix (for example `/dev/vda2[/@rootfs]`). Strip that
# annotation before asking lsblk about the backing block device, then compare the test disk
# against the complete root-device ancestry so both partition and whole-disk roots are guarded.
root_block_source=${root_source%%\[*}
root_devices=$(lsblk --inverse --noheadings --raw --output PATH "$root_block_source")
if printf '%s\n' "$root_devices" | grep --fixed-strings --line-regexp --quiet -- "$device"; then
  printf '%s\n' 'refusing disk operations: test disk is part of the guest root device' >&2
  exit 1
fi
filesystem_type=$(blkid --output value --match-tag TYPE "$device" 2>/dev/null || true)
if [ -z "$filesystem_type" ]; then
  # The provisioner attaches an empty, standalone QCOW2 exclusively for this test. Format it
  # inside the disposable guest only after verifying it is not the guest's root disk and is
  # unmounted and has no filesystem, partition-table, or other detectable signatures. Existing
  # non-Btrfs signatures are never overwritten.
  test -z "$(wipefs --noheadings --output TYPE "$device" | tr -d '[:space:]')"
  test -z "$(lsblk --noheadings --output NAME "$device" | tail -n +2 | tr -d '[:space:]')"
  mkfs.btrfs --force --quiet "$device"
else
  test "$filesystem_type" = btrfs
fi
test "$(blkid --output value --match-tag TYPE "$device")" = btrfs

install --directory --mode 0755 "$mount_root"
chmod 0755 "$mount_root"
mount "$device" "$mount_root"
# Mounting overlays the host directory with the Btrfs top-level inode, whose mode may have been
# changed by an earlier disposable test. Make the mounted parent traversable before giving the
# daemon access to its child state subvolume.
chmod 0755 "$mount_root"
mounted=true
btrfs subvolume create "$state_subvolume" >/dev/null
install --directory --owner homekhelper --group homekhelper --mode 0700 "$state_subvolume/shares"
chown homekhelper:homekhelper "$state_subvolume"
install --directory --mode 0755 "$generation_root"

install --directory --mode 0755 /etc/systemd/system/homekhelperd.service.d
cat > "$override" <<EOF
[Service]
Environment=HOMEKHELPER_STATE_PATH=$state_subvolume/homekhelper.db HOMEKHELPER_MANAGED_SHARE_ROOT=$state_subvolume/shares
# State is the only mutable part, while installed generations remain immutable.  The daemon and
# resolver must nevertheless traverse the Btrfs mount point itself under ProtectSystem=strict;
# whitelisting only the child subvolume leaves the parent inaccessible in systemd's mount
# namespace and turns the first activation into a misleading EACCES failure.
ReadWritePaths=$mount_root
ExecStartPre=
ExecStartPre=+$artifacts/corec recover-systemd-activation --root $generation_root --state-subvolume $state_subvolume --managed-parent $mount_root --snapshot-dir snapshots
ExecStartPre=+/usr/bin/homekhelper-generation-resolver --generation-root $generation_root
ExecStart=
ExecStart=/usr/bin/homekhelper-generation-resolver --generation-root $generation_root --execute
EOF
override_installed=true
systemctl daemon-reload
systemctl reset-failed homekhelperd.service
systemctl restart homekhelperd.service
systemctl is-active --quiet homekhelperd.service
for _ in $(seq 1 30); do
  if curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null; then
    break
  fi
  sleep 1
done
curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null
printf '%s\n' 'started package daemon with isolated Btrfs state'
public_key="$artifacts/trusted.public"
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
if ! "$artifacts/corec" activate-systemd "$first_id" --root "$generation_root" \
  --state-subvolume "$state_subvolume" --managed-parent "$mount_root" \
  --snapshot-dir snapshots >"$artifacts/first-activation.log" 2>&1; then
  cat "$artifacts/first-activation.log" >&2
  systemctl status homekhelperd.service --no-pager >&2 || true
  journalctl -u homekhelperd.service --no-pager -n 80 >&2 || true
  exit 1
fi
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
  --snapshot-dir snapshots --health-url http://127.0.0.1:19081/api/v1/health \
  --recovery-health-url http://127.0.0.1:9080/api/v1/health >"$artifacts/failure.log" 2>&1; then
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

# Exercise boot-time recovery from a hard interruption after the candidate pointer has switched
# and its real Btrfs snapshot is journaled, but before corec can perform its health-gate rollback.
crash_log="$artifacts/abrupt-activation.log"
"$artifacts/corec" activate-systemd "$second_id" --root "$generation_root" \
  --state-subvolume "$state_subvolume" --managed-parent "$mount_root" \
  --snapshot-dir snapshots --health-url http://127.0.0.1:19081/api/v1/health \
  --recovery-health-url http://127.0.0.1:9080/api/v1/health >"$crash_log" 2>&1 &
activation_pid=$!
crash_checkpoint=false
for _ in $(seq 1 200); do
  if [ "$(cat "$generation_root/current" 2>/dev/null || true)" = "$second_id" ] && \
     [ -s "$generation_root/activation-recovery.json" ]; then
    python3 - "$generation_root/activation-recovery.json" "$second_id" <<'PY'
import json
import sys

journal = json.load(open(sys.argv[1], encoding="utf-8"))
assert journal["target"] == sys.argv[2]
assert journal["snapshot"] is not None and journal["snapshot"]["readonly"] is True
PY
    kill -0 "$activation_pid" 2>/dev/null || {
      cat "$crash_log" >&2
      printf '%s\n' 'corec exited before the abrupt-interruption checkpoint' >&2
      exit 1
    }
    kill -KILL "$activation_pid"
    wait "$activation_pid" 2>/dev/null || true
    crash_checkpoint=true
    break
  fi
  kill -0 "$activation_pid" 2>/dev/null || {
    cat "$crash_log" >&2
    printf '%s\n' 'activation exited before its durable snapshot checkpoint' >&2
    exit 1
  }
  sleep 0.1
done
[ "$crash_checkpoint" = true ] || {
  kill -KILL "$activation_pid" 2>/dev/null || true
  wait "$activation_pid" 2>/dev/null || true
  cat "$crash_log" >&2
  printf '%s\n' 'timed out waiting for the journaled Btrfs snapshot checkpoint' >&2
  exit 1
}
systemctl stop homekhelperd.service
systemctl reset-failed homekhelperd.service
systemctl start homekhelperd.service
systemctl is-active --quiet homekhelperd.service
for _ in $(seq 1 30); do
  if curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null; then
    break
  fi
  sleep 1
done
curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null
test "$(cat "$generation_root/current")" = "$first_id"
test ! -e "$generation_root/previous"
test ! -e "$generation_root/activation-recovery.json"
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
printf '%s\n' 'recovered the interrupted activation from its Btrfs snapshot during systemd startup'
REMOTE

printf 'Signed candidate %s passed Btrfs generation activation and rollback VM integration.\n' \
    "$actual_candidate_sha256"
