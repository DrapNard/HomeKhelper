#!/usr/bin/env bash
# Verify the physical TPM2 credential path without creating persistent TPM objects or changing
# ownership. This explicitly uses the host TPM resource manager but never formats disks, changes
# PCRs, clears the TPM, writes persistent TPM objects, or touches block devices.
set -euo pipefail
umask 077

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

readonly repository_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
readonly homectl="${HOMEKHELPER_HOMECTL:-$repository_root/target/debug/homectl}"
test -x "$homectl" || {
    printf '%s\n' "homectl executable is unavailable: $homectl (build -p homectl first)" >&2
    exit 1
}
(( EUID == 0 )) || {
    printf '%s\n' 'the SecretStore lifecycle check must run as root to stage service-owned temporary state' >&2
    exit 1
}
getent passwd homekhelper >/dev/null || {
    printf '%s\n' 'the host SecretStore lifecycle check requires the homekhelper service account' >&2
    exit 1
}
test -S /run/homekhelper/privileged.sock || {
    printf '%s\n' 'the HomeKhelper privileged TPM socket is unavailable' >&2
    exit 1
}

readonly temp_root="$(mktemp -d /tmp/homekhelper-host-tpm-e2e.XXXXXX)"
stage='temporary state setup'
cleanup() {
    local status=$?
    trap - EXIT
    if (( status != 0 )); then
        printf 'Host TPM SecretStore E2E failed during %s.\n' "$stage" >&2
    fi
    case "$temp_root" in
        /tmp/homekhelper-host-tpm-e2e.*) rm -rf -- "$temp_root" ;;
        *)
            printf 'Refusing cleanup outside the expected /tmp test directory: %s\n' "$temp_root" >&2
            status=1
            ;;
    esac
    exit "$status"
}
trap cleanup EXIT
chown homekhelper:homekhelper "$temp_root"
install -d -o homekhelper -g homekhelper -m 0700 \
    "$temp_root/source" "$temp_root/imported"

readonly source_state="$temp_root/source/homekhelper.db"
readonly imported_state="$temp_root/imported/homekhelper.db"
readonly recovery_package="$temp_root/recovery-package"
readonly post_rotation_package="$temp_root/recovery-package-after-rotation"
readonly source_credential="$temp_root/source/secrets/integration/tpm-e2e.cred"
readonly imported_record="$temp_root/imported/secrets/integration/tpm-e2e.secret"
readonly imported_probe="$temp_root/imported/secrets/integration/tpm-probe.secret"
readonly imported_tpm_wrapper="$temp_root/imported/secrets/.homekhelper-recoverable-v1/host/vault/data-key.cred"
readonly recovery_key="$(openssl rand -hex 32)"
readonly replacement_recovery_key="$(openssl rand -hex 32)"
readonly secret="$(openssl rand -hex 32)"
readonly probe_secret="$(openssl rand -hex 32)"

# Each key is converted to exactly 32 bytes in a pipe. No plaintext key or secret is written to
# the temporary tree, shell history, a filename, or an argument list.
readonly key_to_stdin='import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))'
run_homectl() {
    runuser -u homekhelper -- "$homectl" "$@"
}
assert_secret_not_on_disk() {
    local value=$1
    if ! printf '%s' "$value" | python3 -c \
        'import pathlib, sys; needle=sys.stdin.buffer.read(); root=pathlib.Path(sys.argv[1]); found=any(needle in path.read_bytes() for path in root.rglob("*") if path.is_file()); sys.exit(1 if found else 0)' \
        "$temp_root"; then
        printf '%s\n' 'a plaintext test secret was found in the temporary SecretStore tree' >&2
        return 1
    fi
}

stage='host TPM SecretStore write'
printf '%s' "$secret" | run_homectl secret put integration tpm-e2e \
    --state-path "$source_state" >/dev/null 2>/dev/null
test -f "$source_credential"
test "$(stat -c '%a' "$source_credential")" = 600
assert_secret_not_on_disk "$secret"

stage='recovery export from the host TPM store'
printf '%s' "$recovery_key" | python3 -c "$key_to_stdin" \
    | run_homectl secret recovery-export "$recovery_package" \
        --state-path "$source_state" --i-understand-this-exports-all-secrets \
        >/dev/null 2>/dev/null

stage='dual-wrapper import using the host TPM'
printf '%s' "$recovery_key" | python3 -c "$key_to_stdin" \
    | run_homectl secret recovery-import "$recovery_package" \
        --state-path "$imported_state" --tpm-wrapped >/dev/null 2>/dev/null
test -f "$imported_record"
assert_secret_not_on_disk "$secret"

# Both operations go through the normal platform selector. They force a fresh TPM unwrap of the
# data key, then exercise SecretStore::put and SecretStore::get without printing either value.
stage='host TPM dual-wrapper SecretStore write'
printf '%s' "$probe_secret" | run_homectl secret put integration tpm-probe \
    --state-path "$imported_state" >/dev/null 2>/dev/null
test -f "$imported_probe"
assert_secret_not_on_disk "$secret"
assert_secret_not_on_disk "$probe_secret"

stage='host TPM dual-wrapper SecretStore read'
printf '%s' "$secret" | run_homectl secret verify integration tpm-e2e \
    --state-path "$imported_state" >/dev/null 2>/dev/null
printf '%s' "$probe_secret" | run_homectl secret verify integration tpm-probe \
    --state-path "$imported_state" >/dev/null 2>/dev/null

stage='host TPM dual-wrapper recovery-key rotation'
printf '%s%s' "$recovery_key" "$replacement_recovery_key" \
    | python3 -c "$key_to_stdin" \
    | run_homectl secret recovery-key-rotate \
        --state-path "$imported_state" >/dev/null 2>/dev/null

stage='old recovery-key rejection'
if printf '%s' "$recovery_key" | python3 -c "$key_to_stdin" \
    | run_homectl secret recovery-export "$temp_root/old-key-must-fail" \
        --state-path "$imported_state" --i-understand-this-exports-all-secrets \
        >/dev/null 2>"$temp_root/old-key-rejection.log"; then
    printf '%s\n' 'the old recovery key still opened the rotated dual-wrapper vault' >&2
    exit 1
fi
test ! -e "$temp_root/old-key-must-fail"
grep -F -- 'recovery package authentication failed' "$temp_root/old-key-rejection.log" >/dev/null

stage='replacement recovery-key acceptance'
printf '%s' "$replacement_recovery_key" | python3 -c "$key_to_stdin" \
    | run_homectl secret recovery-export "$post_rotation_package" \
        --state-path "$imported_state" --i-understand-this-exports-all-secrets \
        >/dev/null 2>/dev/null
printf '%s' "$replacement_recovery_key" | python3 -c "$key_to_stdin" \
    | run_homectl secret recovery-verify "$post_rotation_package" \
        >/dev/null 2>/dev/null
assert_secret_not_on_disk "$secret"
assert_secret_not_on_disk "$probe_secret"

stage='host TPM in-place wrapper-loss and rebind recovery'
mv -- "$imported_tpm_wrapper" "$temp_root/imported-tpm-wrapper.unavailable"
if printf '%s' "$secret" | run_homectl secret verify integration tpm-e2e \
    --state-path "$imported_state" >/dev/null 2>"$temp_root/missing-wrapper-rejection.log"; then
    printf '%s\n' 'SecretStore unexpectedly opened while its TPM wrapper was missing.' >&2
    exit 1
fi
test ! -e "$imported_tpm_wrapper"
grep -F -- 'secret backend unavailable' "$temp_root/missing-wrapper-rejection.log" >/dev/null
printf '%s' "$replacement_recovery_key" | python3 -c "$key_to_stdin" \
    | run_homectl secret recovery-tpm-rebind --state-path "$imported_state" \
        >/dev/null 2>/dev/null
test -f "$imported_tpm_wrapper"
test "$(stat -c '%a' "$imported_tpm_wrapper")" = 600
printf '%s' "$secret" | run_homectl secret verify integration tpm-e2e \
    --state-path "$imported_state" >/dev/null 2>/dev/null
printf '%s' "$probe_secret" | run_homectl secret verify integration tpm-probe \
    --state-path "$imported_state" >/dev/null 2>/dev/null
assert_secret_not_on_disk "$secret"
assert_secret_not_on_disk "$probe_secret"
printf '%s\n' 'Host TPM SecretStore write/read, recovery-key rotation, rejection, and in-place TPM rebind checks passed.'
