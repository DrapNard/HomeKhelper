#!/usr/bin/env bash
# LUKS smoke test against a new sparse file and loop device inside the disposable Debian VM.
# This script never discovers, formats, or mounts a host device or an existing VM disk.
set -euo pipefail

: "${HOMEKHELPER_RUN_LUKS_VM_E2E:?set to 1 to run the disposable VM test}"
[[ $HOMEKHELPER_RUN_LUKS_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_LUKS_VM_E2E must be 1' >&2
    exit 2
}

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13-v4}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly stage="/tmp/homekhelper-privileged-luks-e2e-${BASHPID}-$(date +%s)"
helper_binary="${PWD}/target/debug/homekhelper-privileged"
candidate_helper_tmp=''
cleanup_candidate_helper() {
    if [[ -n $candidate_helper_tmp ]]; then
        rm -f -- "$candidate_helper_tmp"
    fi
}
trap cleanup_candidate_helper EXIT

if [[ -n ${HOMEKHELPER_SIGNED_CANDIDATE_DIR:-} ]]; then
    candidate_archive="$HOMEKHELPER_SIGNED_CANDIDATE_DIR/candidate-artifact.tar"
    tools/candidate_artifact.sh verify "$HOMEKHELPER_SIGNED_CANDIDATE_DIR"
    candidate_helper_tmp=$(mktemp \
        "$HOMEKHELPER_SIGNED_CANDIDATE_DIR/.luks-helper.XXXXXXXX")
    tar --extract --to-stdout --file="$candidate_archive" \
        target/debug/homekhelper-privileged > "$candidate_helper_tmp"
    chmod 0700 "$candidate_helper_tmp"
    helper_binary=$candidate_helper_tmp
fi

[[ -x $helper_binary ]] || {
    printf 'LUKS E2E helper binary is missing or not executable: %s\n' "$helper_binary" >&2
    exit 1
}

scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$helper_binary" "$ssh_target:$stage"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$stage'" <<'REMOTE'
set -euo pipefail
stage=$1

if ! command -v /usr/sbin/cryptsetup >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none
  apt-get update --quiet
  apt-get install --yes --quiet cryptsetup-bin
fi
command -v /usr/sbin/cryptsetup >/dev/null
command -v losetup >/dev/null
image=$(mktemp /var/tmp/homekhelper-luks-e2e.XXXXXX)
loop=''
mapper=''
cleanup() {
  if [[ -n $mapper ]] && [[ -e /dev/mapper/$mapper ]]; then
    /usr/sbin/cryptsetup close -- "$mapper" || true
  fi
  if [[ -n $loop ]]; then
    losetup --detach "$loop" || true
  fi
  rm -f -- "$image"
  rm -f -- "$stage"
}
trap cleanup EXIT

truncate --size 256M "$image"
loop=$(losetup --find --show "$image")
[[ $loop =~ ^/dev/[A-Za-z0-9_-]+$ ]]
identity=$(python3 - "$loop" <<'PY'
import os, sys
st = os.stat(sys.argv[1])
print(f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}")
PY
)
mapper="hkh-${loop##*/}"

bad=$(printf '%s' "{\"luks_format\":{\"command\":{\"device\":\"$loop\",\"device_identity\":\"$identity\",\"key\":[116,101,115,116,45,107,101,121],\"confirmation\":\"FORMAT LUKS /dev/not-this-device\"}}}" \
  | "$stage" apply 2>&1 || true)
if [[ $bad != *"LUKS format confirmation does not match"* ]]; then
  printf 'LUKS helper returned an unexpected result for the incorrect confirmation: %s\n' "$bad" >&2
  exit 1
fi

python3 - "$loop" "$identity" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_format":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "key":list(b"temporary-vm-only-test-key"),
    "confirmation":f"FORMAT LUKS {sys.argv[1]}"
}}}))
PY

[[ $(blkid --output value --match-tag TYPE "$loop") == crypto_LUKS ]]

# Enrollment rejects an incorrect confirmation, then adds a distinct recovery credential.
bad_enrollment=$(python3 - "$loop" "$identity" <<'PY' | "$stage" apply 2>&1 || true
import json, sys
print(json.dumps({"luks_enroll_recovery_key":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "current_key":list(b"temporary-vm-only-test-key"),
    "recovery_key":list(b"temporary-vm-recovery-key"),
    "confirmation":"ENROLL LUKS RECOVERY KEY /dev/not-this-device"
}}}))
PY
)
if [[ $bad_enrollment != *"LUKS recovery enrollment confirmation does not match"* ]]; then
  printf 'LUKS helper returned an unexpected result for incorrect recovery confirmation: %s\n' "$bad_enrollment" >&2
  exit 1
fi

python3 - "$loop" "$identity" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_enroll_recovery_key":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "current_key":list(b"temporary-vm-only-test-key"),
    "recovery_key":list(b"temporary-vm-recovery-key"),
    "confirmation":f"ENROLL LUKS RECOVERY KEY {sys.argv[1]}"
}}}))
PY
# Retrying enrollment after a lost response must not add another keyslot.
python3 - "$loop" "$identity" <<'PY' | "$stage" apply | grep -q 'luks_recovery_key_enrolled'
import json, sys
print(json.dumps({"luks_enroll_recovery_key":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "current_key":list(b"temporary-vm-only-test-key"),
    "recovery_key":list(b"temporary-vm-recovery-key"),
    "confirmation":f"ENROLL LUKS RECOVERY KEY {sys.argv[1]}"
}}}))
PY

# Verify that the recovery credential actually opens the device, then close it before rotation.
python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_open":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3],
    "key":list(b"temporary-vm-recovery-key")
}}}))
PY
python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_close":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3]
}}}))
PY

# Rotation rejects an incorrect confirmation before changing a keyslot.
bad_rotation=$(python3 - "$loop" "$identity" <<'PY' | "$stage" apply 2>&1 || true
import json, sys
print(json.dumps({"luks_rotate_key":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "old_key":list(b"temporary-vm-only-test-key"),
    "new_key":list(b"rotated-vm-only-test-key"),
    "confirmation":"ROTATE LUKS KEY /dev/not-this-device"
}}}))
PY
)
if [[ $bad_rotation != *"LUKS key rotation confirmation does not match"* ]]; then
  printf '%s\n' 'LUKS helper did not reject the incorrect rotation confirmation' >&2
  exit 1
fi

# The helper adds the replacement key, tests it, then revokes the old key. Key bytes are
# delivered over transient helper input and anonymous file descriptors, never argv or disk.
python3 - "$loop" "$identity" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_rotate_key":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "old_key":list(b"temporary-vm-only-test-key"),
    "new_key":list(b"rotated-vm-only-test-key"),
    "confirmation":f"ROTATE LUKS KEY {sys.argv[1]}"
}}}))
PY

# A repeated request models losing the first response: old is now invalid and replacement is
# valid, so retry must report success without adding another slot or removing the new key.
python3 - "$loop" "$identity" <<'PY' | "$stage" apply | grep -q '"luks_key_rotated"'
import json, sys
print(json.dumps({"luks_rotate_key":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "old_key":list(b"temporary-vm-only-test-key"),
    "new_key":list(b"rotated-vm-only-test-key"),
    "confirmation":f"ROTATE LUKS KEY {sys.argv[1]}"
}}}))
PY

old_open=$(python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply 2>&1 || true
import json, sys
print(json.dumps({"luks_open":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3],
    "key":list(b"temporary-vm-only-test-key")
}}}))
PY
)
if [[ $old_open != *"LUKS open command failed"* ]]; then
  printf '%s\n' 'Old LUKS key still opened the volume after rotation' >&2
  exit 1
fi

# Rotation removes only the old primary passphrase; the separately enrolled recovery key stays valid.
python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_open":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3],
    "key":list(b"temporary-vm-recovery-key")
}}}))
PY
python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_close":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3]
}}}))
PY

# Recovery-key replacement rejects an incorrect confirmation without changing either credential.
bad_recovery_rotation=$(python3 - "$loop" "$identity" <<'PY' | "$stage" apply 2>&1 || true
import json, sys
print(json.dumps({"luks_rotate_recovery_key":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "current_key":list(b"rotated-vm-only-test-key"),
    "old_recovery_key":list(b"temporary-vm-recovery-key"),
    "new_recovery_key":list(b"replacement-vm-recovery-key"),
    "confirmation":"ROTATE LUKS RECOVERY KEY /dev/not-this-device"
}}}))
PY
)
if [[ $bad_recovery_rotation != *"LUKS recovery rotation confirmation does not match"* ]]; then
  printf 'LUKS helper returned an unexpected result for incorrect recovery rotation confirmation: %s\n' "$bad_recovery_rotation" >&2
  exit 1
fi
python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_open":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3],
    "key":list(b"temporary-vm-recovery-key")
}}}))
PY
python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_close":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3]
}}}))
PY

# Replacement is added and verified before any old recovery slot is removed. The request is safe
# to repeat after a lost response: current and replacement keys remain valid while old is absent.
python3 - "$loop" "$identity" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_rotate_recovery_key":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "current_key":list(b"rotated-vm-only-test-key"),
    "old_recovery_key":list(b"temporary-vm-recovery-key"),
    "new_recovery_key":list(b"replacement-vm-recovery-key"),
    "confirmation":f"ROTATE LUKS RECOVERY KEY {sys.argv[1]}"
}}}))
PY
python3 - "$loop" "$identity" <<'PY' | "$stage" apply | grep -q '"luks_recovery_key_rotated"'
import json, sys
print(json.dumps({"luks_rotate_recovery_key":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "current_key":list(b"rotated-vm-only-test-key"),
    "old_recovery_key":list(b"temporary-vm-recovery-key"),
    "new_recovery_key":list(b"replacement-vm-recovery-key"),
    "confirmation":f"ROTATE LUKS RECOVERY KEY {sys.argv[1]}"
}}}))
PY

old_recovery_open=$(python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply 2>&1 || true
import json, sys
print(json.dumps({"luks_open":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3],
    "key":list(b"temporary-vm-recovery-key")
}}}))
PY
)
if [[ $old_recovery_open != *"LUKS open command failed"* ]]; then
  printf '%s\n' 'Old LUKS recovery key still opened the volume after replacement' >&2
  exit 1
fi

python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_open":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3],
    "key":list(b"replacement-vm-recovery-key")
}}}))
PY
python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_close":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3]
}}}))
PY

# Recovery-key removal refuses an incorrect confirmation before touching keyslots.
bad_recovery_removal=$(python3 - "$loop" "$identity" <<'PY' | "$stage" apply 2>&1 || true
import json, sys
print(json.dumps({"luks_remove_recovery_key":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "current_key":list(b"rotated-vm-only-test-key"),
    "recovery_key":list(b"replacement-vm-recovery-key"),
    "confirmation":"REMOVE LUKS RECOVERY KEY /dev/not-this-device"
}}}))
PY
)
if [[ $bad_recovery_removal != *"LUKS recovery removal confirmation does not match"* ]]; then
  printf 'LUKS helper returned an unexpected result for incorrect recovery removal confirmation: %s\n' "$bad_recovery_removal" >&2
  exit 1
fi

# Remove only the recovery credential. Current-key validation is required before/after the
# operation, and a lost response can be retried without touching the surviving current key.
python3 - "$loop" "$identity" <<'PY' | "$stage" apply | grep -q 'luks_recovery_key_removed'
import json, sys
print(json.dumps({"luks_remove_recovery_key":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "current_key":list(b"rotated-vm-only-test-key"),
    "recovery_key":list(b"replacement-vm-recovery-key"),
    "confirmation":f"REMOVE LUKS RECOVERY KEY {sys.argv[1]}"
}}}))
PY
python3 - "$loop" "$identity" <<'PY' | "$stage" apply | grep -q 'luks_recovery_key_removed'
import json, sys
print(json.dumps({"luks_remove_recovery_key":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2],
    "current_key":list(b"rotated-vm-only-test-key"),
    "recovery_key":list(b"replacement-vm-recovery-key"),
    "confirmation":f"REMOVE LUKS RECOVERY KEY {sys.argv[1]}"
}}}))
PY

removed_recovery_open=$(python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply 2>&1 || true
import json, sys
print(json.dumps({"luks_open":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3],
    "key":list(b"replacement-vm-recovery-key")
}}}))
PY
)
if [[ $removed_recovery_open != *"LUKS open command failed"* ]]; then
  printf '%s\n' 'Removed LUKS recovery key still opened the volume' >&2
  exit 1
fi

# The still-valid current key must continue opening the volume after recovery removal.
python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_open":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3],
    "key":list(b"rotated-vm-only-test-key")
}}}))
PY
python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_close":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3]
}}}))
PY

# The replacement key enters helper stdin and is never passed as a command-line argument.
python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply
import json, sys
print(json.dumps({"luks_open":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3],
    "key":list(b"rotated-vm-only-test-key")
}}}))
PY
[[ -b /dev/mapper/$mapper ]]

# Reopening the active mapper and closing an already closed mapper are idempotent; status is read-only.
python3 - "$loop" "$identity" "$mapper" <<'PY' | "$stage" apply | grep -q '"already_open":true'
import json, sys
print(json.dumps({"luks_open":{"command":{
    "device":sys.argv[1], "device_identity":sys.argv[2], "mapper":sys.argv[3],
    "key":list(b"rotated-vm-only-test-key")
}}}))
PY
printf '%s' "{\"luks_status\":{\"command\":{\"device\":\"$loop\",\"device_identity\":\"$identity\",\"mapper\":\"$mapper\"}}}" \
  | "$stage" apply | grep -q '"open":true'
printf '%s' "{\"luks_close\":{\"command\":{\"device\":\"$loop\",\"device_identity\":\"$identity\",\"mapper\":\"$mapper\"}}}" \
  | "$stage" apply
[[ ! -e /dev/mapper/$mapper ]]
printf '%s' "{\"luks_close\":{\"command\":{\"device\":\"$loop\",\"device_identity\":\"$identity\",\"mapper\":\"$mapper\"}}}" \
  | "$stage" apply | grep -q '"already_closed":true'
REMOTE

printf '%s\n' 'LUKS VM integration test passed.'

if [[ ${HOMEKHELPER_RUN_LUKS_BOOT_UNLOCK_VM_E2E:-0} == 1 ]]; then
    HOMEKHELPER_RUN_LUKS_BOOT_UNLOCK_VM_E2E=1 \
        "$PWD/tools/luks_boot_unlock_vm_e2e.sh"
fi
