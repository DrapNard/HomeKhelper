#!/usr/bin/env bash
# Install the exact verified candidate into a loopback-only Debian 13 guest and test Podman
# Compose journal recovery after SIGKILL and systemd restart of homekhelperd. No images are pulled and
# the guest workload has no network or volumes.
set -euo pipefail
umask 077

: "${HOMEKHELPER_RUN_COMPOSE_STARTUP_RECOVERY_VM_E2E:?set to 1 to run the disposable VM acceptance gate}"
[[ $HOMEKHELPER_RUN_COMPOSE_STARTUP_RECOVERY_VM_E2E == 1 ]] || exit 2
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the disposable VM integration administrator password}"
: "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set the verified candidate directory}"

readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-$vm_root/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@$ssh_host}"
readonly known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-$vm_root/known_hosts}"
readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
readonly token=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
readonly remote_root="/var/tmp/homekhelper-compose-startup-recovery-$token"
readonly password_base64=$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')
readonly candidate_commit=$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")
remote_stage_created=false
remote_test_started=false

[[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] || {
    printf '%s\n' 'This runner permits only a loopback SSH forward to the disposable VM.' >&2
    exit 2
}
[[ -f $ssh_key && ! -L $ssh_key && -f $known_hosts && ! -L $known_hosts ]] || {
    printf '%s\n' 'VM root must contain its SSH key and pinned known-hosts file.' >&2
    exit 2
}
[[ -d $candidate_directory && ! -L $candidate_directory && -n $candidate_commit ]] || {
    printf '%s\n' 'A valid verified candidate directory is required.' >&2
    exit 2
}
[[ $candidate_commit == "$(git -C "$project_root" rev-parse HEAD)" ]] || {
    printf '%s\n' 'Verified candidate commit does not match the current checkout.' >&2
    exit 2
}

ssh_vm() {
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
}

scp_vm() {
    scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" "$@"
}

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    if [[ $remote_stage_created == true ]]; then
        if ssh_vm "test -d '$remote_root' && test ! -L '$remote_root' && \\
            test -f '$remote_root/.owner' && test \"\$(cat '$remote_root/.owner')\" = '$token' && \\
            rm -rf -- '$remote_root'" >/dev/null 2>&1; then
            remote_stage_created=false
        else
            printf 'warning: preserving or could not clean guest runner directory %s\n' "$remote_root" >&2
            [[ $status -ne 0 ]] || status=1
        fi
    fi
    if [[ $remote_test_started == true && $status -ne 0 ]]; then
        printf '%s\n' 'The guest test preserves fixture containers and its recovery journal on failure for diagnosis.' >&2
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

nice -n 19 taskset -c "${HOMEKHELPER_VERIFY_CPU:-2}" \
    "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
ssh_vm 'virt=$(systemd-detect-virt --vm); case "$virt" in qemu|kvm) ;; *) exit 1 ;; esac; . /etc/os-release; test "$ID" = debian && test "$VERSION_ID" = 13; command -v podman >/dev/null; systemctl is-active --quiet homekhelperd.service'

printf 'Installing exact verified candidate %s into the disposable Debian guest.\n' "$candidate_commit"
HOMEKHELPER_VM_ROOT="$vm_root" \
HOMEKHELPER_VM_SSH_PORT="$ssh_port" \
HOMEKHELPER_VM_SSH_HOST=127.0.0.1 \
HOMEKHELPER_VM_SSH_TARGET="$ssh_target" \
HOMEKHELPER_VM_KNOWN_HOSTS="$known_hosts" \
HOMEKHELPER_VM_OFFLINE=1 \
HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory" \
    "$project_root/tools/install_vm_e2e.sh"

expected_daemon_sha256=$(awk '$2 == "target/debug/homekhelperd" { print $1 }' \
    "$candidate_directory/artifacts.sha256")
[[ $expected_daemon_sha256 =~ ^[0-9a-f]{64}$ ]] || {
    printf '%s\n' 'Verified candidate omitted a valid daemon digest.' >&2
    exit 2
}
ssh_vm "set -eu
pid=\$(systemctl show --property MainPID --value homekhelperd.service)
installed=\$(sha256sum /usr/bin/homekhelperd | cut -d ' ' -f 1)
running=\$(sha256sum \"/proc/\$pid/exe\" | cut -d ' ' -f 1)
printf 'Candidate daemon SHA-256 expected=%s installed=%s running=%s\\n' '$expected_daemon_sha256' \"\$installed\" \"\$running\"
test \"\$installed\" = '$expected_daemon_sha256'
test \"\$running\" = '$expected_daemon_sha256'
"

ssh_vm "test ! -e '$remote_root' && test ! -L '$remote_root' && install -d -o root -g root -m 0700 '$remote_root' && printf '%s\\n' '$token' >'$remote_root/.owner' && chmod 0600 '$remote_root/.owner'"
remote_stage_created=true
scp_vm "$project_root/tools/compose_startup_recovery_vm_e2e.py" "$ssh_target:$remote_root/"
remote_test_started=true
printf 'Running two-container daemon-restart recovery on verified candidate %s. Image must already be present in the guest.\n' \
    "$candidate_commit"
ssh_vm "HOMEKHELPER_RUN_COMPOSE_STARTUP_RECOVERY_VM_E2E=1 HOMEKHELPER_E2E_PASSWORD_BASE64='$password_base64' python3 - '$remote_root/compose_startup_recovery_vm_e2e.py'" <<'REMOTE'
import base64
import os
import runpy
import sys

password = base64.b64decode(os.environ["HOMEKHELPER_E2E_PASSWORD_BASE64"], validate=True).decode()
os.environ["HOMEKHELPER_E2E_PASSWORD"] = password
os.environ.pop("HOMEKHELPER_E2E_PASSWORD_BASE64", None)
runpy.run_path(sys.argv[1], run_name="__main__")
REMOTE

nice -n 19 taskset -c "${HOMEKHELPER_VERIFY_CPU:-2}" \
    "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
printf 'Compose startup recovery passed on verified candidate %s.\n' "$candidate_commit"
