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
readonly vm_ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
export HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port"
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
readonly supplied_candidate_directory="${HOMEKHELPER_SIGNED_CANDIDATE_DIR:-}"
readonly skip_release_preflight="${HOMEKHELPER_SKIP_RELEASE_PREFLIGHT:-0}"
[[ $skip_release_preflight == 0 || $skip_release_preflight == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_SKIP_RELEASE_PREFLIGHT must be 0 or 1' >&2
    exit 2
}
[[ $skip_release_preflight == 0 || -n $supplied_candidate_directory ]] || {
    printf '%s\n' 'skipping the preflight requires an existing signed candidate directory' >&2
    exit 2
}
readonly record_root_directory="${HOMEKHELPER_ACCEPTANCE_RECORD_ROOT:-${XDG_CACHE_HOME:-$HOME/.cache}/homekhelper/acceptance}"
mkdir -p -- "$record_root_directory"
if [[ -n $supplied_candidate_directory ]]; then
    [[ -d $supplied_candidate_directory && ! -L $supplied_candidate_directory ]] || {
        printf '%s\n' 'supplied signed candidate directory must be a real directory' >&2
        exit 2
    }
    readonly candidate_directory=$(cd -- "$supplied_candidate_directory" && pwd -P)
    readonly record_directory=$(mktemp -d \
        "$record_root_directory/homekhelper-acceptance-record.XXXXXXXX")
else
    readonly record_directory=$(mktemp -d \
        "$record_root_directory/homekhelper-acceptance-record.XXXXXXXX")
    readonly candidate_directory=$record_directory
fi
readonly requested_temporary_parent="${HOMEKHELPER_ACCEPTANCE_TMPDIR_PARENT:-/tmp}"
[[ -d $requested_temporary_parent && ! -L $requested_temporary_parent ]] || {
    printf 'acceptance temporary parent must be an existing real directory: %s\n' \
        "$requested_temporary_parent" >&2
    exit 2
}
readonly temporary_parent=$(realpath --canonicalize-existing -- "$requested_temporary_parent")
readonly temporary_directory="${temporary_parent%/}/hkacc-${UID}-$$"
[[ ! -e $temporary_directory && ! -L $temporary_directory ]] || {
    printf 'acceptance temporary path already exists: %s\n' "$temporary_directory" >&2
    exit 1
}
mkdir -m 0700 -- "$temporary_directory"
export TMPDIR="$temporary_directory"
cleanup_temporary_directory() {
    [[ $temporary_directory == "$temporary_parent"/hkacc-"$UID"-* \
        && -d $temporary_directory && ! -L $temporary_directory ]] \
        || return 0
    rm -rf -- "$temporary_directory"
}
trap cleanup_temporary_directory EXIT
readonly results_file="$record_directory/results.tsv"
git rev-parse HEAD > "$record_directory/commit.txt"
git status --porcelain > "$record_directory/worktree.txt"
printf 'step\tstatus\texit_code\telapsed_seconds\tcommand\n' > "$results_file"
printf 'Acceptance records: %s\n' "$record_directory"
step_number=0
candidate_artifact_ready=0
format_command_label() {
    local argument argument_upper argument_name quoted_argument label='' redact_next=0
    for argument in "$@"; do
        if (( redact_next )); then
            argument=REDACTED
            redact_next=0
        else
            argument_upper=${argument^^}
            if [[ $argument_upper == --PASSWORD || $argument_upper == -PASSWORD \
                || $argument_upper == --TOKEN || $argument_upper == -TOKEN \
                || $argument_upper == --SECRET || $argument_upper == -SECRET \
                || $argument_upper == --API-KEY || $argument_upper == -API-KEY \
                || $argument_upper == --PRIVATE-KEY || $argument_upper == -PRIVATE-KEY ]]; then
                redact_next=1
            elif [[ $argument == *=* ]]; then
                argument_name=${argument%%=*}
                argument_upper=${argument_name^^}
                case "$argument_upper" in
                    *PASSWORD*|*TOKEN*|*SECRET*|*_KEY|*API-KEY*|*CREDENTIAL*)
                        argument="$argument_name=REDACTED"
                        ;;
                esac
            fi
        fi
        printf -v quoted_argument '%q' "$argument"
        if [[ -n $label ]]; then
            label+=' '
        fi
        label+=$quoted_argument
    done
    printf '%s' "$label"
}
run() {
    local started exit_code status log_file command_label
    step_number=$((step_number + 1))
    started=$SECONDS
    log_file=$(printf '%s/%02d.log' "$record_directory" "$step_number")
    command_label=$(format_command_label "$@")
    printf '\n==> %s\n' "$command_label"
    if "$@" 2>&1 | tee "$log_file"; then
        # Every integration gate verifies the signed candidate manifest and archive digest,
        # then rechecks every runtime binary against that signed inventory. This catches both
        # tampering and any later Cargo invocation that silently replaces the tested candidate.
        if [[ ${candidate_artifact_ready:-0} == 1 ]] && \
            ! tools/candidate_artifact.sh verify "$candidate_directory" \
                >>"$log_file" 2>&1; then
            exit_code=1
            status=failed
        else
            exit_code=0
            status=passed
        fi
    else
        exit_code=$?
        status=failed
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$step_number" "$status" "$exit_code" \
        "$((SECONDS - started))" "$command_label" >> "$results_file"
    if (( exit_code != 0 )); then
        printf 'Acceptance stopped at step %s; command failure or candidate artifact drift. Records retained in %s\n' \
            "$step_number" "$record_directory" >&2
        exit "$exit_code"
    fi
}

record_candidate_evidence() {
    local candidate_commit source_commit archive_digest manifest_digest signature_digest
    candidate_commit=$(sed -n 's/^commit //p' \
        "$candidate_directory/candidate-artifact.manifest")
    source_commit=$(git rev-parse HEAD)
    [[ $candidate_commit == "$source_commit" ]] || {
        printf 'signed candidate commit %s does not match source checkout %s\n' \
            "$candidate_commit" "$source_commit" >&2
        return 1
    }
    archive_digest=$(sha256sum -- "$candidate_directory/candidate-artifact.tar" \
        | cut -d ' ' -f 1)
    manifest_digest=$(sha256sum -- "$candidate_directory/candidate-artifact.manifest" \
        | cut -d ' ' -f 1)
    signature_digest=$(sha256sum -- "$candidate_directory/candidate-artifact.sig" \
        | cut -d ' ' -f 1)
    {
        printf 'format homekhelper-acceptance-candidate-v1\n'
        printf 'candidate-commit %s\n' "$candidate_commit"
        printf 'candidate-archive-sha256 %s\n' "$archive_digest"
        printf 'candidate-manifest-sha256 %s\n' "$manifest_digest"
        printf 'candidate-signature-sha256 %s\n' "$signature_digest"
    } > "$record_directory/candidate-evidence.txt"
    candidate_artifact_ready=1
}

# The installer deliberately leaves a new appliance without an account.  All following VM
# checks are browser/API tests, so create their dedicated administrator once after installation.
# Keep the password out of the remote command arguments; this VM is disposable but the same
# rule makes the acceptance harness representative of the production bootstrap flow.
bootstrap_acceptance_administrator() {
    local password_base64 remote_script result
    password_base64=$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')
    remote_script=$(cat <<'REMOTE'
set -euo pipefail
password=$(printf '%s' '__ACCEPTANCE_PASSWORD_BASE64__' | base64 --decode)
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
if [ "$bootstrap_status" = 201 ]; then
    printf 'bootstrap:201'
    exit 0
fi

# A reused disposable VM may already contain the integration account from an earlier acceptance
# run. Reset only that dedicated local account through homectl's physical-recovery path; never
# clear the state database or weaken the bootstrap/authentication behavior.
printf '%s' "$password" | homectl recovery reset-password \
    --i-understand-this-resets-local-access integration-admin >/dev/null
login_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    --header 'content-type: application/json' --data "$payload" \
    http://127.0.0.1:9080/api/v1/auth/login)
printf 'recovery-login:%s' "$login_status"
REMOTE
)
    remote_script=${remote_script//__ACCEPTANCE_PASSWORD_BASE64__/$password_base64}
    result=$(printf '%s\n' "$remote_script" | ssh -F /dev/null -o BatchMode=yes \
        -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$HOMEKHELPER_VM_ROOT/known_hosts" \
        -i "$HOMEKHELPER_VM_ROOT/id_ed25519" -p "$vm_ssh_port" \
        root@127.0.0.1 'bash -s')
    [[ $result == login:200 || $result == bootstrap:201 || $result == recovery-login:200 ]] || {
        printf 'could not bootstrap disposable VM administrator (%s)\n' "$result" >&2
        return 1
    }
}

# The non-mutating candidate checks are part of the record, not merely developer convenience.
if [[ $skip_release_preflight == 0 ]]; then
    run make release-preflight
fi

# Build one source-free candidate archive, sign its package and binary inventory, then install
# those exact bytes in the disposable guest. Focused gates may rebuild `corec` to create signed
# test fixtures, but every executable and packaging input in the installed candidate is frozen.
if [[ -n $supplied_candidate_directory ]]; then
    run tools/candidate_artifact.sh verify "$candidate_directory"
else
    run tools/candidate_artifact.sh create "$candidate_directory"
fi
record_candidate_evidence
export HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory"
run make install-vm-e2e
run env HOMEKHELPER_RUN_VERIFIED_INSTALL_VM_E2E=1 \
    HOMEKHELPER_VM_ROOT="$HOMEKHELPER_VM_ROOT" \
    HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" \
    HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory" \
    make verified-install-vm-e2e
printf '%s\n' 'Verified signed candidate artifact and runtime binary digests:'
cat "$candidate_directory/artifacts.sha256"
if [[ -f "$HOMEKHELPER_VM_ROOT/debian-13-genericcloud-amd64.qcow2" ]]; then
    sha512sum "$HOMEKHELPER_VM_ROOT/debian-13-genericcloud-amd64.qcow2" > "$record_directory/debian-image.sha512"
fi
run env HOMEKHELPER_RUN_RECOVERY_VM_E2E=1 make recovery-vm-e2e
run env HOMEKHELPER_RUN_BUILDD_VM_E2E=1 make buildd-vm-e2e
run env HOMEKHELPER_RUN_BUILDER_SETUP_VM_E2E=1 \
    HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory" \
    HOMEKHELPER_VM_ROOT="$HOMEKHELPER_VM_ROOT" \
    HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" \
    make builder-setup-vm-e2e
run env HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory" \
    HOMEKHELPER_VM_ROOT="$HOMEKHELPER_VM_ROOT" \
    HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" \
    make plugin-buildd-activation-vm-e2e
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
run env HOMEKHELPER_RUN_LUKS_VM_E2E=1 make luks-vm-e2e
run env HOMEKHELPER_RUN_CONTAINER_BTRFS_VM_E2E=1 tools/container_btrfs_vm_e2e.sh
run env HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory" \
    HOMEKHELPER_VM_ROOT="$HOMEKHELPER_VM_ROOT" \
    HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" \
    HOMEKHELPER_VM_ADMIN_PASSWORD="$HOMEKHELPER_VM_ADMIN_PASSWORD" \
    make storage-migration-ui-vm-e2e
run env HOMEKHELPER_RUN_GENERATION_VM_E2E=1 make release-upgrade-vm-e2e

run make docker-vm-e2e
run tools/podman_vm_e2e.sh
run env HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory" \
    HOMEKHELPER_VM_ROOT="$HOMEKHELPER_VM_ROOT" \
    HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" \
    HOMEKHELPER_VM_ADMIN_PASSWORD="$HOMEKHELPER_VM_ADMIN_PASSWORD" \
    make compose-startup-recovery-vm-e2e
readonly caddy_vm_root="/var/tmp/homekhelper-container-caddy-v0-${UID}-$$-$RANDOM"
run env HOMEKHELPER_RUN_CONTAINER_CADDY_VM_E2E=1 \
    HOMEKHELPER_CONTAINER_CADDY_VM_ROOT="$caddy_vm_root" \
    tools/container_caddy_route_vm_e2e.sh
run env HOMEKHELPER_BACKUP_VM_E2E=1 tools/backup_vm_e2e.sh
run env HOMEKHELPER_SFTP_VM_E2E=1 make sftp-vm-e2e
run env HOMEKHELPER_BACKUP_SMB_VM_E2E=1 make backup-smb-vm-e2e
run env HOMEKHELPER_VM_ROOT="$HOMEKHELPER_VM_ROOT" HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" \
    make backup-s3-garage-vm-e2e
run env HOMEKHELPER_WIREGUARD_TUNNEL_PROVISION=1 \
    HOMEKHELPER_WIREGUARD_TUNNEL_VM_A_ROOT="$record_directory/wireguard-a" \
    HOMEKHELPER_WIREGUARD_TUNNEL_VM_B_ROOT="$record_directory/wireguard-b" \
    tools/wireguard_tunnel_vm_e2e.sh
run tools/openvpn_vm_e2e.sh
run make tailnet-vm-e2e
run tools/dnsmasq_vm_e2e.sh
run tools/unbound_vm_e2e.sh
run tools/caddy_vm_e2e.sh
run env HOMEKHELPER_RUN_TRAEFIK_VM_E2E=1 \
    HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory" \
    HOMEKHELPER_VM_ROOT="$HOMEKHELPER_VM_ROOT" \
    HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" \
    HOMEKHELPER_VM_ADMIN_PASSWORD="$HOMEKHELPER_VM_ADMIN_PASSWORD" \
    make traefik-vm-e2e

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
