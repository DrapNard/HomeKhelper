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

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    'bash -s' <<'REMOTE'
set -euo pipefail

test -c /dev/tpm0
test -c /dev/tpmrm0
command -v systemd-creds >/dev/null
if ! command -v tpm2_getcap >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update >/dev/null
  apt-get install --yes tpm2-tools >/dev/null
fi
tpm2_getcap properties-fixed | grep --fixed-strings --quiet TPM2_PT_FAMILY_INDICATOR

root=$(mktemp -d /tmp/homekhelper-tpm-e2e.XXXXXX)
cleanup() {
  rm -rf -- "$root"
}
trap cleanup EXIT
credential="$root/secret.cred"
secret=$(openssl rand -hex 32)
printf '%s' "$secret" | systemd-creds encrypt --with-key=tpm2 - "$credential"
test -s "$credential"
! grep --fixed-strings --quiet -- "$secret" "$credential"
round_trip=$(systemd-creds decrypt "$credential")
test "$round_trip" = "$secret"
REMOTE

printf '%s\n' 'TPM2 credential VM integration test passed.'
