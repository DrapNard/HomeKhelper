#!/usr/bin/env bash
# Verify the physical TPM2 credential path without creating persistent TPM objects or changing
# ownership. This explicitly uses the host TPM resource manager but never formats disks, changes
# PCRs, clears the TPM, or writes a host configuration file.
set -euo pipefail

: "${HOMEKHELPER_RUN_HOST_TPM_E2E:?set to 1 to verify the physical TPM2 credential path}"
[[ $HOMEKHELPER_RUN_HOST_TPM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_HOST_TPM_E2E must be 1' >&2
    exit 2
}

readonly tpm_device='/dev/tpmrm0'
test -c "$tpm_device" || {
    printf '%s\n' "physical TPM2 resource manager is unavailable: $tpm_device" >&2
    exit 1
}
command -v systemd-creds >/dev/null || {
    printf '%s\n' 'systemd-creds is required for the TPM2 SecretStore backend' >&2
    exit 1
}
if [[ ! -r $tpm_device || ! -w $tpm_device ]]; then
    printf '%s\n' "the invoking account cannot access $tpm_device; grant the HomeKhelper service account explicit TPM resource-manager permission, then rerun" >&2
    exit 1
fi

# The credential exists only in pipes. It is random, never printed, and no plaintext/ciphertext
# file is created on the host.
secret=$(openssl rand -hex 32)
ciphertext=$(printf '%s' "$secret" | systemd-creds encrypt --with-key=tpm2 --name=homekhelper-host-tpm-e2e - -)
round_trip=$(printf '%s' "$ciphertext" | systemd-creds decrypt - -)
[[ $round_trip == "$secret" ]] || {
    printf '%s\n' 'physical TPM2 credential round trip returned unexpected plaintext' >&2
    exit 1
}
printf '%s\n' 'Physical TPM2 systemd-creds round trip passed.'
