#!/usr/bin/env bash
# Compose the Linux V0 acceptance matrix using only an already-provisioned disposable VM and
# the separate, loopback-only three-node topology. This script deliberately requires explicit
# consent and an explicitly named guest Btrfs disk; it never discovers or formats a host disk.
set -euo pipefail

: "${HOMEKHELPER_RUN_LINUX_V0_ACCEPTANCE:?set to 1 to run the Linux V0 acceptance laboratory}"
[[ $HOMEKHELPER_RUN_LINUX_V0_ACCEPTANCE == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_LINUX_V0_ACCEPTANCE must be 1' >&2
    exit 2
}
: "${HOMEKHELPER_VM_ROOT:?set the root of a freshly provisioned disposable Debian VM}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the dedicated disposable VM administrator password}"
: "${HOMEKHELPER_BTRFS_VM_DEVICE:?set the explicitly attached guest-only Btrfs disk, for example /dev/vdb}"

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly requested_device=$HOMEKHELPER_BTRFS_VM_DEVICE
[[ $requested_device =~ ^/dev/[A-Za-z0-9._-]+$ ]] || {
    printf '%s\n' 'HOMEKHELPER_BTRFS_VM_DEVICE must be a direct /dev path' >&2
    exit 2
}
[[ -f "$HOMEKHELPER_VM_ROOT/id_ed25519" && -f "$HOMEKHELPER_VM_ROOT/known_hosts" ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_ROOT is not a provisioned disposable VM root' >&2
    exit 2
}

cd "$root_directory"
readonly record_directory=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-acceptance-record.XXXXXXXX")
readonly results_file="$record_directory/results.tsv"
git rev-parse HEAD > "$record_directory/commit.txt"
git status --porcelain > "$record_directory/worktree.txt"
printf 'step\tstatus\texit_code\telapsed_seconds\tcommand\n' > "$results_file"
printf 'Acceptance records: %s\n' "$record_directory"
step_number=0
run() {
    local started exit_code status log_file command_label
    step_number=$((step_number + 1))
    started=$SECONDS
    log_file=$(printf '%s/%02d.log' "$record_directory" "$step_number")
    printf -v command_label '%q ' "$@"
    printf '\n==> %s\n' "$*"
    if "$@" 2>&1 | tee "$log_file"; then
        exit_code=0
        status=passed
    else
        exit_code=$?
        status=failed
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$step_number" "$status" "$exit_code" \
        "$((SECONDS - started))" "$command_label" >> "$results_file"
    if (( exit_code != 0 )); then
        printf 'Acceptance stopped at step %s; records retained in %s\n' "$step_number" "$record_directory" >&2
        exit "$exit_code"
    fi
}

# The installer deliberately leaves a new appliance without an account.  All following VM
# checks are browser/API tests, so create their dedicated administrator once after installation.
# Keep the password out of the remote command arguments; this VM is disposable but the same
# rule makes the acceptance harness representative of the production bootstrap flow.
bootstrap_acceptance_administrator() {
    local password_base64 result
    password_base64=$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')
    result=$(ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$HOMEKHELPER_VM_ROOT/known_hosts" \
        -i "$HOMEKHELPER_VM_ROOT/id_ed25519" -p "${HOMEKHELPER_VM_SSH_PORT:-2222}" \
        root@127.0.0.1 "bash -s -- '$password_base64'" <<'REMOTE'
set -euo pipefail
password=$(printf '%s' "$1" | base64 --decode)
payload=$(printf '%s' "$password" | python3 -c '
import json
import sys
print(json.dumps({
    "username": "integration-admin",
    "display_name": "Linux V0 Acceptance Administrator",
    "password": sys.stdin.read(),
}))
')
login_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    --header 'content-type: application/json' --data "$payload" \
    http://127.0.0.1:9080/api/v1/auth/login)
if [ "$login_status" = 200 ]; then
    printf 'login:200'
    exit 0
fi
bootstrap_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    --header 'content-type: application/json' --data "$payload" \
    http://127.0.0.1:9080/api/v1/auth/bootstrap)
printf 'bootstrap:%s' "$bootstrap_status"
REMOTE
)
    [[ $result == login:200 || $result == bootstrap:201 ]] || {
        printf 'could not bootstrap disposable VM administrator (%s)\n' "$result" >&2
        return 1
    }
}

# The non-mutating candidate checks are part of the record, not merely developer convenience.
run make release-preflight

# These operate only inside the explicitly supplied guest. `install` is repeated first so every
# later assertion covers the binaries built from this candidate checkout.
run make install-vm-e2e
# Preserve the identities of the exact binaries copied by the installer, plus the release
# daemon used by the generation gate. This records built artifacts without copying credentials.
sha256sum target/debug/{homekhelperd,homekhelper-privileged,homekhelper-webdav,homekhelper-generation-resolver,homekhelper-buildd,homectl,corec} \
    target/release/homekhelperd > "$record_directory/artifacts.sha256"
if [[ -f "$HOMEKHELPER_VM_ROOT/debian-13-genericcloud-amd64.qcow2" ]]; then
    sha512sum "$HOMEKHELPER_VM_ROOT/debian-13-genericcloud-amd64.qcow2" > "$record_directory/debian-image.sha512"
fi
run env HOMEKHELPER_RUN_RECOVERY_VM_E2E=1 make recovery-vm-e2e
run env HOMEKHELPER_RUN_BUILDD_VM_E2E=1 make buildd-vm-e2e
run bootstrap_acceptance_administrator
run make policy-vm-e2e
run make api-e2e
run make secrets-vm-e2e
run make shares-vm-e2e
run make webdav-vm-e2e
run make ui-vm-e2e
run env HOMEKHELPER_RUN_PASSKEY_VM_E2E=1 make passkey-vm-e2e
# These pinned IdP containers bind only inside the disposable guest. Authentik has its own
# explicit gate until its browser callback passes against a recorded release.
run env HOMEKHELPER_RUN_KEYCLOAK_VM_E2E=1 make keycloak-oidc-vm-e2e
run env HOMEKHELPER_RUN_KANIDM_VM_E2E=1 make kanidm-oidc-vm-e2e
run env HOMEKHELPER_RUN_OIDC_PROVIDER_VM_E2E=1 make oidc-provider-vm-e2e

# Each Btrfs gate validates that this exact requested device is not root and is unmounted before
# formatting. They run serially because a test is allowed to reformat this disposable disk.
run env HOMEKHELPER_RUN_BTRFS_VM_E2E=1 make btrfs-vm-e2e
run env HOMEKHELPER_RUN_STORAGE_FORMAT_VM_E2E=1 tools/storage_format_vm_e2e.sh
run env HOMEKHELPER_RUN_CONTAINER_BTRFS_VM_E2E=1 tools/container_btrfs_vm_e2e.sh
run env HOMEKHELPER_RUN_GENERATION_VM_E2E=1 make release-upgrade-vm-e2e

run make docker-vm-e2e
run tools/podman_vm_e2e.sh
run env HOMEKHELPER_BACKUP_VM_E2E=1 tools/backup_vm_e2e.sh
run env HOMEKHELPER_SFTP_VM_E2E=1 make sftp-vm-e2e
run env HOMEKHELPER_BACKUP_SMB_VM_E2E=1 make backup-smb-vm-e2e
run env HOMEKHELPER_WIREGUARD_TUNNEL_PROVISION=1 tools/wireguard_tunnel_vm_e2e.sh
run tools/openvpn_vm_e2e.sh
run make tailnet-vm-e2e
run tools/dnsmasq_vm_e2e.sh
run tools/unbound_vm_e2e.sh
run tools/caddy_vm_e2e.sh

# This final gate provisions and destroys its own separate three-node laboratory; it never shares
# the single-VM disk above. It is intentionally last because it is the longest and most complete
# topology assertion.
# QCOW2 writes from three guests can exhaust a shared /tmp tmpfs during package installation.
# Keep the topology's regular files in the user's cache unless the caller selected another root.
readonly topology_root_directory="${HOMEKHELPER_NODES_THREE_VM_ROOT_DIRECTORY:-${XDG_CACHE_HOME:-$HOME/.cache}/homekhelper/vm-tests}"
mkdir -p -- "$topology_root_directory"
run env HOMEKHELPER_RUN_NODES_THREE_VM_E2E=1 \
    HOMEKHELPER_NODES_THREE_VM_ROOT_DIRECTORY="$topology_root_directory" tools/nodes_three_vm_e2e.sh

printf '%s\n' 'Linux V0 acceptance laboratory passed. Record this exact commit and all command output for sign-off.'
