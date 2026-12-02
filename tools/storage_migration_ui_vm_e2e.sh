#!/usr/bin/env bash
# Exercise the app-editor Btrfs volume migration against the installed verified candidate in a
# disposable Debian QCOW2 guest. The test creates/formats only guest-local sparse image files.
set -euo pipefail
umask 077

: "${HOMEKHELPER_RUN_STORAGE_MIGRATION_UI_VM_E2E:?set to 1 to run the disposable browser migration test}"
[[ $HOMEKHELPER_RUN_STORAGE_MIGRATION_UI_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_STORAGE_MIGRATION_UI_VM_E2E must be 1' >&2
    exit 2
}
: "${HOMEKHELPER_VM_ROOT:?set the root of the disposable Debian QCOW2 guest}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the disposable VM administrator password}"
: "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set the exact verified candidate installed in the guest}"

readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly vm_root=$(cd -- "$HOMEKHELPER_VM_ROOT" && pwd -P)
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-$vm_root/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@$ssh_host}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-$vm_root/known_hosts}"
readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
readonly token=$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
readonly remote_root="/var/tmp/homekhelper-storage-ui-runner-$token"
readonly remote_test="$remote_root/storage_migration_ui_browser_e2e.py"

[[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] || {
    printf '%s\n' 'storage migration browser E2E allows SSH only through the loopback VM forward' >&2
    exit 2
}
[[ -f $ssh_key && ! -L $ssh_key && -f $ssh_known_hosts && ! -L $ssh_known_hosts ]] || {
    printf '%s\n' 'VM root must contain its SSH key and pinned known-hosts file' >&2
    exit 2
}
compgen -G "$vm_root/*.qcow2" >/dev/null || {
    printf '%s\n' 'VM root must contain a QCOW2 backing image for this disposable guest' >&2
    exit 2
}
[[ -d $candidate_directory && ! -L $candidate_directory ]] || {
    printf '%s\n' 'verified candidate directory must be a real directory' >&2
    exit 2
}

ssh_vm() {
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" \
        "$ssh_target" "$@"
}

scp_vm() {
    scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" "$@"
}

candidate_commit=$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")
[[ -n $candidate_commit && $candidate_commit == "$(git -C "$project_root" rev-parse HEAD)" ]] || {
    printf '%s\n' 'verified candidate commit does not match this checkout' >&2
    exit 2
}
nice -n 19 taskset -c 2 "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"

ssh_vm 'virt=$(systemd-detect-virt --vm); case "$virt" in qemu|kvm) ;; *) exit 1 ;; esac; . /etc/os-release; test "$ID" = debian && test "$VERSION_ID" = 13'
ssh_vm 'command -v docker >/dev/null && command -v chromium >/dev/null && systemctl is-active --quiet homekhelperd.service && systemctl is-active --quiet homekhelper-privileged.service'
ssh_vm "test ! -e '$remote_root' && test ! -L '$remote_root' && install -d -o root -g root -m 0700 '$remote_root'"
scp_vm "$project_root/tools/storage_migration_ui_browser_e2e.py" \
    "$project_root/tools/ui_browser_vm_e2e.py" "$ssh_target:$remote_root/"

remote_started=false
remote_completed=false
cleanup_upload() {
    if [[ $remote_started == false || $remote_completed == true ]]; then
        ssh_vm "test -d '$remote_root' && test ! -L '$remote_root' && rm -rf -- '$remote_root'" \
            >/dev/null 2>&1 || true
    else
        printf 'Browser migration failed after launch; preserving uploaded test files at %s in guest\n' \
            "$remote_root" >&2
    fi
}
trap cleanup_upload EXIT

printf 'Running browser migration against installed verified candidate %s\n' "$candidate_commit"
remote_started=true
printf '%s\0' "$HOMEKHELPER_VM_ADMIN_PASSWORD" |
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        "bash -c 'IFS= read -r -d \"\" HOMEKHELPER_UI_PASSWORD; export HOMEKHELPER_UI_PASSWORD HOMEKHELPER_RUN_STORAGE_MIGRATION_UI_VM_E2E=1; exec python3 \"$remote_test\"'"

remote_completed=true
nice -n 19 taskset -c 2 "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
printf 'Browser Btrfs migration passed on verified candidate %s\n' "$candidate_commit"
