#!/usr/bin/env bash
# Copy and run the browser test only inside the disposable Debian VM.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"

if [[ ${HOMEKHELPER_RUN_UI_CANDIDATE_VM_E2E:-0} == 1 ]]; then
    : "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set the freshly built signed candidate directory}"
    readonly source_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
    [[ -d $HOMEKHELPER_SIGNED_CANDIDATE_DIR && ! -L $HOMEKHELPER_SIGNED_CANDIDATE_DIR ]] || {
        printf '%s\n' 'signed candidate directory must be a real directory' >&2
        exit 2
    }
    readonly candidate_directory="$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)"
    readonly candidate_daemon="$candidate_directory/target/debug/homekhelperd"
    readonly remote_root="/tmp/homekhelper-ui-candidate-$(id -u)-$$"
    cpu2() { nice -n 19 taskset -c 2 "$@"; }
    ssh_vm() {
        ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
            -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
    }
    cleanup_candidate() {
        ssh_vm "case '$remote_root' in /tmp/homekhelper-ui-candidate-*) rm -rf -- '$remote_root';; esac" \
            >/dev/null 2>&1 || true
    }
    [[ $HOMEKHELPER_RUN_UI_CANDIDATE_VM_E2E == 1 ]] || {
        printf '%s\n' 'HOMEKHELPER_RUN_UI_CANDIDATE_VM_E2E must be 1' >&2
        exit 2
    }
    [[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] || {
        printf '%s\n' 'candidate UI E2E permits SSH only through the VM loopback forward' >&2
        exit 2
    }
    [[ -f $candidate_daemon && ! -L $candidate_daemon && -x $candidate_daemon ]] || {
        printf 'signed candidate has no executable daemon: %s\n' "$candidate_daemon" >&2
        exit 2
    }
    trap cleanup_candidate EXIT
    cpu2 "$source_root/tools/candidate_artifact.sh" verify "$candidate_directory"
    readonly candidate_commit="$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")"
    [[ -n $candidate_commit && $candidate_commit == "$(git -C "$source_root" rev-parse HEAD)" ]] || {
        printf '%s\n' 'signed candidate commit does not match the current checkout' >&2
        exit 2
    }
    readonly candidate_sha256="$(sha256sum -- "$candidate_daemon" | cut -d ' ' -f 1)"
    ssh_vm 'virt=$(systemd-detect-virt --vm); case "$virt" in qemu|kvm) ;; *) exit 1 ;; esac; . /etc/os-release; test "$ID" = debian && test "$VERSION_ID" = 13' \
        || { printf '%s\n' 'candidate browser E2E requires the loopback Debian 13 QEMU guest'; exit 1; }
    ssh_vm 'if ! command -v chromium >/dev/null; then export TMPDIR=/var/tmp; apt-get update >/dev/null && apt-get install --yes chromium >/dev/null; fi'
    ssh_vm "install --directory --mode 0700 '$remote_root'"
    scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
        "$candidate_daemon" tools/ui_isolated_vm_e2e.py tools/ui_browser_vm_e2e.py \
        "$ssh_target:$remote_root/"
    ssh_vm "test \"\$(sha256sum '$remote_root/homekhelperd' | cut -d ' ' -f 1)\" = '$candidate_sha256'"
    printf 'Running Debian browser suite on signed candidate commit %s, daemon SHA-256 %s\n' \
        "$candidate_commit" "$candidate_sha256"
    ssh_vm "python3 '$remote_root/ui_isolated_vm_e2e.py' --daemon '$remote_root/homekhelperd' --browser-test '$remote_root/ui_browser_vm_e2e.py'"
    cpu2 "$source_root/tools/candidate_artifact.sh" verify "$candidate_directory"
    exit 0
fi

: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"

# Browser coverage must be reproducible from the clean Debian VM snapshot rather than relying on
# Chromium having been left behind by another optional integration suite.
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    'if ! command -v chromium >/dev/null; then export TMPDIR=/var/tmp; apt-get update >/dev/null && apt-get install --yes chromium >/dev/null; fi'

scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -P "$ssh_port" tools/ui_browser_vm_e2e.py \
    "$ssh_target:/tmp/homekhelper-ui-browser-e2e.py"

# Send the credential on standard input so it is not exposed in remote command arguments.
printf '%s\0' "$HOMEKHELPER_VM_ADMIN_PASSWORD" |
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
        -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        'bash -c '"'"'IFS= read -r -d "" HOMEKHELPER_UI_PASSWORD; export HOMEKHELPER_UI_PASSWORD; exec python3 /tmp/homekhelper-ui-browser-e2e.py'"'"
