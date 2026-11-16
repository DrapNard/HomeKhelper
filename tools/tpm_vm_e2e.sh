#!/usr/bin/env bash
# Verify TPM2-backed systemd credentials in the disposable Debian VM only.
set -euo pipefail

: "${HOMEKHELPER_RUN_TPM_VM_E2E:?set to 1 to run the disposable TPM VM test}"
[[ $HOMEKHELPER_RUN_TPM_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_TPM_VM_E2E must be 1' >&2
    exit 2
}

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly remote_homectl="/tmp/homekhelper-homectl-tpm-e2e-${$}"

env CARGO_BUILD_JOBS=1 cargo build --locked -p homectl
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    target/debug/homectl "$ssh_target:$remote_homectl"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$remote_homectl'" <<'REMOTE'
set -euo pipefail
readonly homectl="$1"
root=''
stage='remote preflight'
cleanup() {
  local status=$?
  trap - EXIT
  if (( status == 0 )); then
    if [[ -n $root ]]; then
      rm -rf -- "$root"
    fi
    rm -f -- "$homectl"
  else
    printf 'TPM SecretStore E2E failed during %s; diagnostic guest data retained at %s.\n' \
      "$stage" "${root:-uninitialized}" >&2
  fi
  exit "$status"
}
trap cleanup EXIT
test -x "$homectl"

test -c /dev/tpm0
test -c /dev/tpmrm0
command -v systemd-creds >/dev/null
if ! command -v tpm2_getcap >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update >/dev/null
  apt-get install --yes tpm2-tools >/dev/null
fi
tpm_properties=$(tpm2_getcap properties-fixed)
grep --fixed-strings --quiet TPM2_PT_FAMILY_INDICATOR <<<"$tpm_properties"

# The daemon must not see TPM devices. The fixed typed operations run only in the root-owned
# privileged helper, whose already-reviewed host namespace can access the TPM.
stage='privileged helper TPM service preflight'
test "$(systemctl show homekhelperd.service --property=PrivateDevices --value)" = yes
test "$(systemctl show homekhelper-privileged.service --property=User --value)" = root
systemctl is-active --quiet homekhelper-privileged.service

root=$(mktemp -d /tmp/homekhelper-tpm-e2e.XXXXXX)

getent passwd homekhelper >/dev/null || {
  printf '%s\n' 'The TPM SecretStore test requires the installed homekhelper service account.' >&2
  exit 1
}
install --directory --owner=homekhelper --group=homekhelper --mode=0700 \
  "$root/source" "$root/restored"
chown homekhelper:homekhelper "$root"
readonly source_state="$root/source/homekhelper.db"
readonly source_secret="$root/source/secrets/integration/e2e.cred"
readonly recovery_package="$root/recovery-package"
readonly restored_state="$root/restored/homekhelper.db"
readonly restored_secret="$root/restored/secrets/integration/e2e.secret"
readonly recovery_key=$(openssl rand -hex 32)
secret=$(openssl rand -hex 32)
rotated_secret=$(openssl rand -hex 32)

# Exercise HomeKhelper's real SecretStore selection and atomic systemd-creds write, not only the
# systemd utility in isolation. Keep every plaintext value in process memory or a pipe.
stage='initial TPM-backed secret put'
printf '%s' "$secret" | runuser -u homekhelper -- "$homectl" secret put integration e2e \
  --state-path "$source_state" >/dev/null 2>"$root/homectl.log"
test -f "$source_secret"
test ! -e "$root/source/secrets/integration/e2e.secret"
test "$(stat -c '%a' "$source_secret")" = 600
test "$(stat -c '%U:%G' "$source_secret")" = homekhelper:homekhelper
! grep -R -F -- "$secret" "$root"
systemd-creds --name=homekhelper-secret decrypt "$source_secret" - | cmp - <(printf '%s' "$secret")

stage='TPM-backed secret rotation'
printf '%s' "$rotated_secret" | runuser -u homekhelper -- "$homectl" secret rotate integration e2e \
  --state-path "$source_state" >/dev/null 2>>"$root/homectl.log"
! grep -R -F -- "$rotated_secret" "$root"
systemd-creds --name=homekhelper-secret decrypt "$source_secret" - | cmp - <(printf '%s' "$rotated_secret")

# A separately held recovery key exports the TPM-bound value into an authenticated encrypted
# package. The raw TPM wrapper and plaintext secret are never included in that package.
stage='TPM recovery export'
printf '%s' "$recovery_key" | python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))' \
  | runuser -u homekhelper -- "$homectl" secret recovery-export \
  "$recovery_package" --state-path "$source_state" \
  --i-understand-this-exports-all-secrets >/dev/null 2>>"$root/homectl.log"
stage='TPM recovery package verification'
printf '%s' "$recovery_key" | python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))' \
  | runuser -u homekhelper -- "$homectl" secret recovery-verify \
  "$recovery_package" >/dev/null 2>>"$root/homectl.log"
test -d "$recovery_package"
! grep -R -F -- "$rotated_secret" "$recovery_package"
if find "$recovery_package" -type f -name '*.cred' -print -quit | grep -q .; then
  printf '%s\n' 'Recovery package unexpectedly contains a raw machine credential.' >&2
  exit 1
fi

# Simulate loss of the legacy TPM credential after the verified package exists. Restore only from
# the independent recovery key and create a fresh TPM wrapper on the guest. A subsequent ordinary
# SecretStore write must open the new wrapper through systemd-creds; loss must never expose bytes.
rm -f -- "$source_secret"
test ! -e "$source_secret"
test ! -e "$root/source/secrets/integration/e2e.secret"
! grep -R -F -- "$rotated_secret" "$root"
stage='TPM recovery import'
printf '%s' "$recovery_key" | python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))' \
  | runuser -u homekhelper -- "$homectl" secret recovery-import \
  "$recovery_package" --state-path "$restored_state" --tpm-wrapped \
  >/dev/null 2>>"$root/homectl.log"
test -f "$restored_secret"
! grep -R -F -- "$rotated_secret" "$root"

# The normal platform-selected backend must be able to unwrap the replacement TPM key. This
# succeeds only if homectl opened the imported dual-wrapper store and wrote through its DEK.
stage='restored TPM vault probe write'
probe_secret=$(openssl rand -hex 32)
printf '%s' "$probe_secret" | runuser -u homekhelper -- "$homectl" secret put integration probe \
  --state-path "$restored_state" >/dev/null 2>>"$root/homectl.log"
test -f "$root/restored/secrets/integration/probe.secret"
! grep -R -F -- "$probe_secret" "$root"
! grep -R -F -- "$rotated_secret" "$root"
REMOTE

printf '%s\n' 'TPM2 SecretStore and recovery VM integration test passed.'
