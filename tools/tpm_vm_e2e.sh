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
readonly install_candidate="${HOMEKHELPER_TPM_INSTALL_CANDIDATE:-0}"
readonly source_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly ssh_target_host="${ssh_target##*@}"

case "$ssh_target_host" in
    localhost | 127.* | ::1 | \[::1\]) ;;
    *)
        printf '%s\n' 'The TPM E2E accepts only a loopback SSH target; refusing to access a host or external TPM.' >&2
        exit 2
        ;;
esac

[[ $install_candidate == 0 || $install_candidate == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_TPM_INSTALL_CANDIDATE must be 0 or 1' >&2
    exit 2
}

ssh_vm() {
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
}

guest_has_tpm() {
    ssh_vm 'test -c /dev/tpm0 && test -c /dev/tpmrm0 && command -v systemd-creds >/dev/null'
}

guest_tpm_credentials_work() {
    ssh_vm 'bash -s' <<'REMOTE'
set -euo pipefail
printf '%s' 'HomeKhelper disposable TPM preflight' \
  | systemd-creds encrypt --with-key=tpm2 --name=homekhelper-vm-tpm-preflight - - \
  | systemd-creds decrypt - - \
  | cmp - <(printf '%s' 'HomeKhelper disposable TPM preflight')
REMOTE
}

guest_has_privileged_services() {
    ssh_vm 'test "$(systemctl show homekhelperd.service --property=PrivateDevices --value)" = yes \
        && test "$(systemctl show homekhelper-privileged.service --property=User --value)" = root \
        && systemctl is-active --quiet homekhelper-privileged.service \
        && test -S /run/homekhelper/privileged.sock'
}

guest_has_tpm || {
    printf 'The selected QEMU guest lacks /dev/tpm0, /dev/tpmrm0, or systemd-creds: %s:%s\n' \
        "$ssh_target" "$ssh_port" >&2
    printf '%s\n' 'Start the existing disposable guest with its existing swtpm state attached; this test will not provision or reset a TPM.' >&2
    exit 1
}

if ! guest_tpm_credentials_work; then
    cat >&2 <<'EOF'
The guest exposes TPM device nodes, but systemd-creds cannot complete a TPM2 credential
round trip. The recovery E2E requires a TPM implementation with the AES-128-CFB support
used by this systemd credential backend. No host-encrypted or plaintext fallback is used.
This check runs before candidate installation or SecretStore changes.
EOF
    exit 1
fi

if ! guest_has_privileged_services; then
    if [[ $install_candidate != 1 ]]; then
        cat >&2 <<EOF
This Debian guest has a TPM but no active HomeKhelper privileged helper. Install the signed test candidate first, then rerun this gate:

  candidate_dir=$(mktemp -d /tmp/homekhelper-tpm-candidate.XXXXXX)
  CARGO_BUILD_JOBS=1 tools/candidate_artifact.sh create "$candidate_dir"
  HOMEKHELPER_VM_ROOT='$vm_root' HOMEKHELPER_VM_SSH_PORT='$ssh_port' \\
    HOMEKHELPER_VM_KNOWN_HOSTS='$ssh_known_hosts' \\
    HOMEKHELPER_SIGNED_CANDIDATE_DIR="\$candidate_dir" \\
    HOMEKHELPER_TPM_INSTALL_CANDIDATE=1 HOMEKHELPER_RUN_TPM_VM_E2E=1 \\
    tools/tpm_vm_e2e.sh
EOF
        exit 1
    fi

    candidate_directory="${HOMEKHELPER_SIGNED_CANDIDATE_DIR:-}"
    if [[ -z $candidate_directory || ! -d $candidate_directory ]]; then
        printf '%s\n' 'HOMEKHELPER_TPM_INSTALL_CANDIDATE=1 requires HOMEKHELPER_SIGNED_CANDIDATE_DIR to name a candidate artifact directory.' >&2
        exit 2
    fi
    candidate_directory="$(cd -- "$candidate_directory" && pwd -P)"
    "$source_root/tools/candidate_artifact.sh" verify "$candidate_directory"
    (
        cd "$source_root"
        env HOMEKHELPER_VM_ROOT="$vm_root" \
            HOMEKHELPER_VM_SSH_PORT="$ssh_port" \
            HOMEKHELPER_VM_SSH_HOST="$ssh_host" \
            HOMEKHELPER_VM_SSH_TARGET="$ssh_target" \
            HOMEKHELPER_VM_KNOWN_HOSTS="$ssh_known_hosts" \
            HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory" \
            HOMEKHELPER_VM_REUSE_BUILD_ARTIFACTS=0 \
            HOMEKHELPER_VM_OFFLINE=1 \
            "$source_root/tools/install_vm_e2e.sh"
    )
    guest_has_privileged_services || {
        printf '%s\n' 'candidate installation completed, but required privileged TPM services are still not active' >&2
        exit 1
    }
fi

nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 cargo build --offline --locked --jobs 1 -p homectl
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
stage='TPM2 credential round trip'
printf '%s' 'disposable HomeKhelper TPM probe' \
  | systemd-creds encrypt --with-key=tpm2 --name=homekhelper-vm-tpm-probe - - \
  | systemd-creds decrypt - - \
  | cmp - <(printf '%s' 'disposable HomeKhelper TPM probe')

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
  "$root/source" "$root/restored" "$root/reimported"
chown homekhelper:homekhelper "$root"
readonly source_state="$root/source/homekhelper.db"
readonly source_secret="$root/source/secrets/integration/e2e.cred"
readonly recovery_package="$root/recovery-package"
readonly rotated_recovery_package="$root/recovery-package-after-rotation"
readonly restored_state="$root/restored/homekhelper.db"
readonly restored_secret="$root/restored/secrets/integration/e2e.secret"
readonly reimported_state="$root/reimported/homekhelper.db"
readonly reimported_secret="$root/reimported/secrets/integration/e2e.secret"
readonly recovery_key=$(openssl rand -hex 32)
readonly replacement_recovery_key=$(openssl rand -hex 32)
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

# Rotate the independent wrapper on the imported dual-wrapped vault. The old key must no longer
# export any record, while the replacement key must authenticate, export and restore the same
# encrypted records into a second TPM-backed vault.
stage='dual-wrapper recovery-key rotation'
printf '%s%s' "$recovery_key" "$replacement_recovery_key" \
  | python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))' \
  | runuser -u homekhelper -- "$homectl" secret recovery-key-rotate \
    --state-path "$restored_state" >/dev/null 2>>"$root/homectl.log"

stage='old dual-wrapper recovery-key rejection'
if printf '%s' "$recovery_key" \
  | python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))' \
  | runuser -u homekhelper -- "$homectl" secret recovery-export \
    "$root/old-key-must-fail" --state-path "$restored_state" \
    --i-understand-this-exports-all-secrets >/dev/null 2>>"$root/homectl.log"; then
  printf '%s\n' 'The old recovery key still opened the rotated TPM vault.' >&2
  exit 1
fi
test ! -e "$root/old-key-must-fail"

stage='replacement dual-wrapper recovery export and verification'
printf '%s' "$replacement_recovery_key" \
  | python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))' \
  | runuser -u homekhelper -- "$homectl" secret recovery-export \
    "$rotated_recovery_package" --state-path "$restored_state" \
    --i-understand-this-exports-all-secrets >/dev/null 2>>"$root/homectl.log"
printf '%s' "$replacement_recovery_key" \
  | python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))' \
  | runuser -u homekhelper -- "$homectl" secret recovery-verify \
    "$rotated_recovery_package" >/dev/null 2>>"$root/homectl.log"
! grep -R -F -- "$secret" "$rotated_recovery_package"
! grep -R -F -- "$probe_secret" "$rotated_recovery_package"

stage='replacement dual-wrapper recovery import and verification'
printf '%s' "$replacement_recovery_key" \
  | python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))' \
  | runuser -u homekhelper -- "$homectl" secret recovery-import \
    "$rotated_recovery_package" --state-path "$reimported_state" --tpm-wrapped \
    >/dev/null 2>>"$root/homectl.log"
test -f "$reimported_secret"
printf '%s' "$secret" | runuser -u homekhelper -- "$homectl" secret verify \
  integration e2e --state-path "$reimported_state" >/dev/null 2>>"$root/homectl.log"
printf '%s' "$probe_secret" | runuser -u homekhelper -- "$homectl" secret verify \
  integration probe --state-path "$reimported_state" >/dev/null 2>>"$root/homectl.log"
reimported_probe_secret=$(openssl rand -hex 32)
printf '%s' "$reimported_probe_secret" | runuser -u homekhelper -- "$homectl" secret put \
  integration reimport-probe --state-path "$reimported_state" >/dev/null 2>>"$root/homectl.log"
test -f "$root/reimported/secrets/integration/reimport-probe.secret"
! grep -R -F -- "$secret" "$root"
! grep -R -F -- "$probe_secret" "$root"
! grep -R -F -- "$reimported_probe_secret" "$root"
REMOTE

printf '%s\n' 'TPM2 SecretStore and recovery VM integration test passed.'
