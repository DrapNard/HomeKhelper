#!/usr/bin/env bash
# Build a fresh source candidate under a configurable temp root, then run the signed
# installer/recovery guest check.
set -Eeuo pipefail

: "${HOMEKHELPER_RUN_VERIFIED_INSTALL_CANDIDATE_VM_E2E:?set to 1 to run the focused candidate gate}"
[[ $HOMEKHELPER_RUN_VERIFIED_INSTALL_CANDIDATE_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_VERIFIED_INSTALL_CANDIDATE_VM_E2E must be 1' >&2
    exit 2
}
: "${HOMEKHELPER_VM_ROOT:?set the root of a freshly provisioned disposable Debian 13 VM}"

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly record_directory=$(mktemp -d "${TMPDIR:-/var/tmp}/homekhelper-verified-candidate.XXXXXXXX")
readonly temporary_directory="$record_directory/tmp"
readonly target_directory=$(realpath --canonicalize-missing -- \
    "${CARGO_TARGET_DIR:-$root_directory/target}")
readonly vm_root=$(cd -- "$HOMEKHELPER_VM_ROOT" && pwd -P)
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-$vm_root/id_ed25519}"
readonly known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-$vm_root/known_hosts}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
command -v taskset >/dev/null 2>&1 || {
    printf '%s\n' 'taskset is required to pin release builds to one CPU' >&2
    exit 2
}
readonly allowed_cpus=$(awk '/^Cpus_allowed_list:/ { print $2 }' /proc/self/status)
readonly verify_cpu=${allowed_cpus%%[-,]*}
[[ $verify_cpu =~ ^[0-9]+$ ]] || {
    printf 'cannot select one allowed CPU from Cpus_allowed_list: %s\n' "$allowed_cpus" >&2
    exit 2
}
mkdir -m 0700 -- "$temporary_directory"
export TMPDIR="$temporary_directory"

cpu() { nice -n 19 taskset -c "$verify_cpu" "$@"; }
printf 'Current source commit: %s\n' "$(git -C "$root_directory" rev-parse HEAD)"
git -C "$root_directory" status --porcelain=v1 --untracked-files=all \
    > "$record_directory/worktree.txt"
printf 'Fresh candidate records: %s\n' "$record_directory"
[[ -r $ssh_key && -r $known_hosts ]] || {
    printf '%s\n' 'disposable VM SSH key or known_hosts file is missing' >&2
    exit 1
}
case "$target_directory" in
    "$root_directory"/*|/tmp/*|/var/tmp/*) ;;
    *)
        printf '%s\n' 'CARGO_TARGET_DIR must remain inside the workspace, /tmp, or /var/tmp' >&2
        exit 1
        ;;
esac
mkdir -p -- "$target_directory"
ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" root@127.0.0.1 \
    'virt=$(systemd-detect-virt --vm); case "$virt" in qemu|kvm) ;; *) exit 1 ;; esac; . /etc/os-release; test "$ID" = debian && test "$VERSION_ID" = 13 && test ! -e /var/lib/homekhelper-generations/current && command -v curl >/dev/null && command -v setfacl >/dev/null' \
    || { printf '%s\n' 'preflight requires the loopback Debian 13 guest with curl, acl and no active generation'; exit 1; }
df -h "$target_directory" "$record_directory"

# This creates only an ephemeral acceptance signing key. The candidate builder deletes its private
# key on exit; the public key and signature remain alongside the temporary evidence for review.
cpu env CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$target_directory" \
    "$root_directory/tools/candidate_artifact.sh" create "$record_directory" 2>&1 \
    | cpu tee "$record_directory/candidate-create.log"
cpu env CARGO_TARGET_DIR="$target_directory" \
    "$root_directory/tools/candidate_artifact.sh" verify "$record_directory"

cpu env CARGO_TARGET_DIR="$target_directory" \
    HOMEKHELPER_RUN_VERIFIED_INSTALL_VM_E2E=1 \
    HOMEKHELPER_SIGNED_CANDIDATE_DIR="$record_directory" \
    "$root_directory/tools/verified_install_vm_e2e.sh" 2>&1 \
    | cpu tee "$record_directory/verified-install-vm-e2e.log"

cpu env CARGO_TARGET_DIR="$target_directory" \
    "$root_directory/tools/candidate_artifact.sh" verify "$record_directory"
printf 'Fresh signed candidate and installer recovery evidence: %s\n' "$record_directory"
