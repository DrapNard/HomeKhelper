#!/usr/bin/env bash
# Run the individual Docker/Podman workload-removal browser test in an already-running Debian VM.
# This wrapper never starts a VM, formats storage, or accesses host block devices.
set -euo pipefail
umask 077

: "${HOMEKHELPER_RUN_CONTAINER_REMOVAL_UI_VM_E2E:?set to 1 to run the disposable browser test}"
[[ $HOMEKHELPER_RUN_CONTAINER_REMOVAL_UI_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_CONTAINER_REMOVAL_UI_VM_E2E must be 1' >&2
    exit 2
}
: "${HOMEKHELPER_VM_ROOT:?set the root containing the disposable VM SSH key and known_hosts}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the disposable VM administrator password}"
: "${HOMEKHELPER_UI_CONTAINER_IMAGE:?set a preloaded digest-pinned OCI image}"
: "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set the exact verified candidate installed in the guest}"

readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
readonly vm_root=$(cd -- "$HOMEKHELPER_VM_ROOT" && pwd -P)
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-$vm_root/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@$ssh_host}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-$vm_root/known_hosts}"
readonly runtime="${HOMEKHELPER_UI_CONTAINER_RUNTIME:-docker}"
readonly image="$HOMEKHELPER_UI_CONTAINER_IMAGE"
readonly token=$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
readonly remote_root="/var/tmp/homekhelper-container-removal-ui-$token"
readonly remote_test="$remote_root/container_removal_ui_browser_e2e.py"

[[ $runtime == docker || $runtime == podman ]] || {
    printf '%s\n' 'HOMEKHELPER_UI_CONTAINER_RUNTIME must be docker or podman' >&2
    exit 2
}
[[ $image == *@sha256:* ]] || {
    printf '%s\n' 'HOMEKHELPER_UI_CONTAINER_IMAGE must be pinned by digest' >&2
    exit 2
}
[[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] || {
    printf '%s\n' 'container removal browser E2E allows SSH only through the loopback VM forward' >&2
    exit 2
}
[[ -f $ssh_key && ! -L $ssh_key && -f $ssh_known_hosts && ! -L $ssh_known_hosts ]] || {
    printf '%s\n' 'VM root must contain its SSH key and pinned known-hosts file' >&2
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

ssh_vm 'virt=$(systemd-detect-virt --vm); case "$virt" in qemu|kvm) ;; *) exit 1 ;; esac; . /etc/os-release; test "$ID" = debian && test "$VERSION_ID" = 13'
candidate_commit=$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")
[[ -n $candidate_commit && $candidate_commit == "$(git -C "$project_root" rev-parse HEAD)" ]] || {
    printf '%s\n' 'verified candidate commit must match the current checkout' >&2
    exit 2
}
nice -n 19 taskset -c "${HOMEKHELPER_VERIFY_CPU:-2}" \
    "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
ssh_vm 'pid=$(systemctl show --property MainPID --value homekhelperd.service); [[ $pid =~ ^[1-9][0-9]*$ ]] && test "$(readlink -f "/proc/$pid/exe")" = /usr/bin/homekhelperd' \
    || { printf '%s\n' 'running guest daemon is not the installed /usr/bin/homekhelperd' >&2; exit 1; }
readonly installed_daemon_digest=$(ssh_vm \
    'test -f /usr/bin/homekhelperd && test ! -L /usr/bin/homekhelperd && sha256sum /usr/bin/homekhelperd | cut -d " " -f 1')
[[ $installed_daemon_digest =~ ^[0-9a-f]{64}$ ]] || {
    printf '%s\n' 'installed guest daemon does not have a valid SHA-256 digest' >&2
    exit 2
}
candidate_daemon_path=''
candidate_daemon_digest=''
for artifact_path in target/release/homekhelperd target/debug/homekhelperd; do
    artifact_digest=$(awk -v expected_path="$artifact_path" \
        '$2 == expected_path { count += 1; digest = $1 } END { if (count == 1) print digest; else exit 1 }' \
        "$candidate_directory/artifacts.sha256") || continue
    if [[ $artifact_digest =~ ^[0-9a-f]{64}$ \
        && $artifact_digest == "$installed_daemon_digest" ]]; then
        candidate_daemon_path=$artifact_path
        candidate_daemon_digest=$artifact_digest
        break
    fi
done
[[ -n $candidate_daemon_path && $candidate_daemon_digest == "$installed_daemon_digest" ]] || {
    printf '%s\n' 'installed guest daemon digest does not match a signed debug or release candidate artifact' >&2
    exit 2
}
candidate_daemon=$(mktemp "${TMPDIR:-/var/tmp}/homekhelper-container-removal-daemon.XXXXXXXX")
cleanup_candidate_daemon() {
    rm -f -- "$candidate_daemon"
}
trap cleanup_candidate_daemon EXIT
tar --extract --to-stdout --file "$candidate_directory/candidate-artifact.tar" \
    -- "$candidate_daemon_path" > "$candidate_daemon"
[[ $(sha256sum -- "$candidate_daemon" | cut -d ' ' -f 1) == "$candidate_daemon_digest" ]] || {
    printf '%s\n' 'extracted candidate daemon digest differs from the signed inventory' >&2
    exit 1
}
printf 'Installed guest daemon matches verified candidate artifact: %s\n' "$candidate_daemon_path"
ssh_vm 'command -v chromium >/dev/null' \
    || { printf '%s\n' 'Chromium must already be installed in the disposable guest; this runner never installs packages' >&2; exit 1; }
ssh_vm "command -v '$runtime' >/dev/null" \
    || { printf 'The selected %s runtime must already be installed in the disposable guest.\n' "$runtime" >&2; exit 1; }
ssh_vm 'systemctl is-active --quiet homekhelperd.service && systemctl is-active --quiet homekhelper-privileged.service' \
    || { printf '%s\n' 'HomeKhelper daemon and privileged helper must both be active' >&2; exit 1; }
printf -v runtime_q '%q' "$runtime"
printf -v image_q '%q' "$image"
ssh_vm "$runtime_q image inspect $image_q >/dev/null" \
    || { printf '%s\n' 'the digest-pinned test image must already be preloaded in the guest' >&2; exit 1; }
ssh_vm "test ! -e '$remote_root' && test ! -L '$remote_root' && install -d -o root -g root -m 0700 '$remote_root'"
scp_vm "$project_root/tools/container_removal_ui_browser_e2e.py" \
    "$project_root/tools/ui_browser_vm_e2e.py" "$ssh_target:$remote_root/"

remote_started=false
remote_completed=false
cleanup_upload() {
    if [[ $remote_started == false || $remote_completed == true ]]; then
        ssh_vm "test -d '$remote_root' && test ! -L '$remote_root' && rm -rf -- '$remote_root'" \
            >/dev/null 2>&1 || true
    else
        printf 'Container removal browser E2E failed; preserving runner files at %s in the guest.\n' \
            "$remote_root" >&2
    fi
    cleanup_candidate_daemon
}
trap cleanup_upload EXIT

printf -v remote_test_q '%q' "$remote_test"
remote_started=true
printf '%s\0' "$HOMEKHELPER_VM_ADMIN_PASSWORD" |
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        "bash -c 'IFS= read -r -d \"\" HOMEKHELPER_UI_PASSWORD; export HOMEKHELPER_UI_PASSWORD HOMEKHELPER_RUN_CONTAINER_REMOVAL_UI_VM_E2E=1; export HOMEKHELPER_UI_CONTAINER_RUNTIME=$runtime_q HOMEKHELPER_UI_CONTAINER_IMAGE=$image_q; exec taskset -c 0 python3 $remote_test_q'"

remote_completed=true
nice -n 19 taskset -c "${HOMEKHELPER_VERIFY_CPU:-2}" \
    "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
printf 'Individual workload removal UI integration passed for %s.\n' "$runtime"
