#!/usr/bin/env bash
# Exercise the Debian installer only in the disposable, loopback-only integration VM.
# This script never formats, repartitions, or mounts a filesystem.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly offline_mode="${HOMEKHELPER_VM_OFFLINE:-0}"
readonly build_component_worker="${HOMEKHELPER_BUILD_WASM_COMPONENT_WORKER:-0}"
readonly reuse_build_artifacts="${HOMEKHELPER_VM_REUSE_BUILD_ARTIFACTS:-0}"
readonly build_target_directory="${CARGO_TARGET_DIR:-target}"
readonly remote_stage_max_bytes=4294967296
readonly remote_stage_reserve_bytes=268435456
remote_root=''

[[ $offline_mode == 0 || $offline_mode == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_OFFLINE must be 0 or 1' >&2
    exit 2
}
[[ $build_component_worker == 0 || $build_component_worker == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_BUILD_WASM_COMPONENT_WORKER must be 0 or 1' >&2
    exit 2
}
[[ $reuse_build_artifacts == 0 || $reuse_build_artifacts == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_REUSE_BUILD_ARTIFACTS must be 0 or 1' >&2
    exit 2
}

require_disposable_vm() {
    if [[ ! -r $ssh_key || ! -r $ssh_known_hosts ]]; then
        printf '%s\n' "no provisioned disposable VM found at: $vm_root" >&2
        printf '%s\n' 'run `make vm-provision` first, or set HOMEKHELPER_VM_ROOT and HOMEKHELPER_VM_SSH_PORT for an existing disposable VM.' >&2
        exit 2
    fi
    if ! ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" true; then
        printf '%s\n' "the declared disposable VM is not reachable: $ssh_target:$ssh_port" >&2
        printf '%s\n' 'provision it again or select a reachable disposable VM; this test will not use a host machine.' >&2
        exit 2
    fi
}

require_disposable_vm

# The checked-in Debian package policy requires ACL utilities for managed Btrfs snapshots. The
# explicit offline path only verifies that `acl` and setfacl are already present; it never invokes
# apt or changes the guest to acquire dependencies.
if [[ $offline_mode == 1 ]]; then
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        'set -eu; dpkg-query -W -f="\${Status}" acl 2>/dev/null | grep -q "install ok installed" && command -v setfacl >/dev/null || { echo "offline VM is missing required package acl/setfacl" >&2; exit 1; }'
else
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        'if ! dpkg-query -W -f="\${Status}" acl 2>/dev/null | grep -q "install ok installed"; then
            export DEBIAN_FRONTEND=noninteractive
            apt-get -o DPkg::Lock::Timeout=300 update --quiet
            apt-get -o DPkg::Lock::Timeout=300 install --yes --quiet acl
        fi'
fi

readonly artifact_root=$(mktemp -d "${TMPDIR:-/var/tmp}/homekhelper-install-artifacts.XXXXXX")
readonly artifacts_directory="$artifact_root/artifacts"
readonly packaging_directory="$artifact_root/packaging"
cleanup() {
    rm -rf -- "$artifact_root"
    if [[ -n $remote_root ]]; then
        if [[ $remote_root =~ ^/var/tmp/homekhelper-installer-e2e\.[A-Za-z0-9]{8}$ ]]; then
            ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
                -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
                bash -s -- "$remote_root" > /dev/null 2>&1 <<'REMOTE_CLEANUP' || \
                printf 'warning: left VM staging directory for manual cleanup: %s\n' "$remote_root" >&2
set -eu
stage=$1
case "$stage" in
    /var/tmp/homekhelper-installer-e2e.[A-Za-z0-9]*) ;;
    *) echo 'refusing to clean an unexpected VM staging path' >&2; exit 1 ;;
esac
if [ -e "$stage" ] || [ -L "$stage" ]; then
    [ -d "$stage" ] && [ ! -L "$stage" ] \
        || { echo 'refusing to clean a non-directory or symlink VM staging path' >&2; exit 1; }
    [ "$(stat -c '%u:%a' -- "$stage")" = 0:700 ] \
        || { echo 'refusing to clean VM staging without root:root mode 0700 ownership' >&2; exit 1; }
    rm -rf -- "$stage"
fi
REMOTE_CLEANUP
        else
            printf 'warning: refusing to clean unexpected VM staging path: %s\n' "$remote_root" >&2
        fi
    fi
}
trap cleanup EXIT

mkdir -- "$artifacts_directory"
daemon_source_binary=''
signed_candidate_mode=false
if [[ -n ${HOMEKHELPER_SIGNED_CANDIDATE_DIR:-} ]]; then
    signed_candidate_mode=true
    readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd)
    tools/candidate_artifact.sh verify "$candidate_directory"
    readonly candidate_commit=$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")
    readonly source_commit=$(git -C "$(dirname -- "${BASH_SOURCE[0]}")/.." rev-parse HEAD)
    [[ $candidate_commit == "$source_commit" ]] || {
        printf 'signed candidate commit %s does not match installer test source %s; run the gate from the candidate checkout\n' \
            "$candidate_commit" "$source_commit" >&2
        exit 1
    }
    readonly candidate_unpack_directory="$artifact_root/candidate"
    mkdir -- "$candidate_unpack_directory"
    candidate_members=(packaging)
    binaries=(homekhelperd homekhelper-privileged homekhelper-webdav \
        homekhelper-generation-resolver homekhelper-buildd homectl corec)
    for binary in "${binaries[@]}"; do
        candidate_members+=("target/debug/$binary")
    done
    worker_member='target/debug/homekhelper-wasm-component-worker'
    worker_candidate_present=false
    # Do not use grep --quiet here: with pipefail, grep can close the pipe immediately after an
    # early match and make tar exit with SIGPIPE, hiding a present optional binary.
    if tar --list --file "$candidate_directory/candidate-artifact.tar" \
        | grep --fixed-strings --line-regexp "$worker_member" > /dev/null; then
        candidate_members+=("$worker_member")
        worker_candidate_present=true
    fi
    # Candidate archives also carry release binaries and build metadata that this VM installer
    # path never uses. Extract only the signed package inputs so the E2E harness stays within the
    # machine's temporary-disk quota.
    tar --extract --file "$candidate_directory/candidate-artifact.tar" \
        --directory "$candidate_unpack_directory" --no-same-owner --no-same-permissions \
        "${candidate_members[@]}"
    daemon_source_binary="$candidate_unpack_directory/target/debug/homekhelperd"
    cp -a -- "$candidate_unpack_directory/packaging" "$packaging_directory"
    # The signed archive's member list determines whether this optional feature exists. Tar may
    # mask executable bits while extracting under the caller's umask, so do not infer package
    # membership from the temporary extraction mode; `install --mode 0755` below restores the
    # packaged executable bit after the signed bytes have been extracted.
    if [[ $worker_candidate_present == true ]]; then
        binaries+=(homekhelper-wasm-component-worker)
    fi
    for binary in "${binaries[@]}"; do
        install --mode 0755 "$candidate_unpack_directory/target/debug/$binary" \
            "$artifacts_directory/$binary"
    done
else
    daemon_source_binary="$build_target_directory/debug/homekhelperd"
    if [[ $reuse_build_artifacts == 1 ]]; then
        # Reuse only means Cargo may reuse fresh incremental outputs. Always let Cargo compare
        # workspace fingerprints first; otherwise a VM can silently install an outdated daemon
        # after a source patch and produce misleading runtime diagnostics.
        cargo build --workspace --locked --jobs 1
        for binary in homekhelperd homekhelper-privileged homekhelper-webdav \
            homekhelper-generation-resolver homekhelper-buildd homectl corec; do
            [[ -x $build_target_directory/debug/$binary ]] || {
                printf 'requested prebuilt artifact is missing: %s/debug/%s\n' \
                    "$build_target_directory" "$binary" >&2
                exit 1
            }
        done
    else
        cargo build --workspace --locked --jobs 1
    fi
    binaries=(homekhelperd homekhelper-privileged homekhelper-webdav \
        homekhelper-generation-resolver homekhelper-buildd homectl corec)
    if [[ $build_component_worker == 1 ]]; then
        if [[ $reuse_build_artifacts == 1 ]]; then
            [[ -x $build_target_directory/debug/homekhelper-wasm-component-worker ]] || {
                printf '%s\n' 'requested prebuilt WASM component worker is missing' >&2
                exit 1
            }
        else
            cargo build --locked --jobs 1 -p homekhelper-wasm-component-worker \
                --features worker --bin homekhelper-wasm-component-worker
        fi
        binaries+=(homekhelper-wasm-component-worker)
    fi
    for binary in "${binaries[@]}"; do
        install --mode 0755 "$build_target_directory/debug/$binary" "$artifacts_directory/$binary"
    done
    cp -a -- packaging "$packaging_directory"
    if [[ $build_component_worker != 1 ]]; then
        rm -- "$packaging_directory/systemd/homekhelper-wasm-component-worker.service" \
            "$packaging_directory/systemd/homekhelper-wasm-component-worker.socket"
    fi
fi
readonly daemon_source_sha256=$(sha256sum "$daemon_source_binary" | cut -d ' ' -f 1)
readonly daemon_artifact_sha256=$(sha256sum "$artifacts_directory/homekhelperd" | cut -d ' ' -f 1)
printf 'E2E daemon SHA-256 source=%s artifact=%s\n' \
    "$daemon_source_sha256" "$daemon_artifact_sha256"
[[ $daemon_source_sha256 == "$daemon_artifact_sha256" ]] || {
    printf '%s\n' 'the HomeKhelper daemon changed while staging VM install artifacts' >&2
    exit 1
}
# A signed candidate is already a complete, immutable package input. Only the source-build path
# may fill these files from the live checkout; replacing them in candidate mode would make the
# guest test a mixed artifact even though the candidate archive itself still verifies.
if [[ $signed_candidate_mode != true ]]; then
    install --mode 0755 tools/installed_diagnostics.sh \
        "$packaging_directory/homekhelper-diagnostics.sh"
    install --mode 0755 tools/release_attest.sh \
        "$packaging_directory/homekhelper-release-attest.sh"
    install --mode 0755 packaging/verify-release.sh "$packaging_directory/verify-release.sh"
    install --mode 0755 packaging/install-verified-debian.sh \
        "$packaging_directory/install-verified-debian.sh"
fi

# Catch an incomplete optional feature before copying it into the guest. A signed candidate may
# contain both worker systemd units and the executable; the guest installer correctly rejects
# a mismatched pair.
worker_artifact="$artifacts_directory/homekhelper-wasm-component-worker"
worker_service="$packaging_directory/systemd/homekhelper-wasm-component-worker.service"
worker_socket="$packaging_directory/systemd/homekhelper-wasm-component-worker.socket"
if [[ -e $worker_service || -e $worker_socket ]]; then
    [[ -f $worker_service && ! -L $worker_service \
        && -f $worker_socket && ! -L $worker_socket \
        && -f $worker_artifact && ! -L $worker_artifact && -x $worker_artifact ]] || {
        printf '%s\n' 'local staged worker package is incomplete; refusing to copy it to the VM' >&2
        ls -l -- "$packaging_directory/systemd" "$artifacts_directory" >&2 || true
        exit 1
    }
    printf 'Local signed package includes worker binary and units: %s bytes\n' \
        "$(stat --format '%s' "$worker_artifact")"
fi

remote_root=$(ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    'umask 077; mktemp -d /var/tmp/homekhelper-installer-e2e.XXXXXXXX')
[[ $remote_root =~ ^/var/tmp/homekhelper-installer-e2e\.[A-Za-z0-9]{8}$ ]] \
    || { printf '%s\n' 'VM returned an unsafe installer staging path' >&2; exit 1; }

stage_bytes=$(du --summarize --bytes -- "$packaging_directory" "$artifacts_directory" \
    | awk '{ total += $1 } END { printf "%.0f\n", total }')
[[ $stage_bytes =~ ^[0-9]+$ ]] \
    || { printf '%s\n' 'could not determine the bounded VM staging size' >&2; exit 1; }
(( stage_bytes <= remote_stage_max_bytes )) \
    || { printf 'VM staging payload exceeds the %s-byte limit\n' "$remote_stage_max_bytes" >&2; exit 1; }
required_stage_bytes=$((stage_bytes + remote_stage_reserve_bytes))
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    bash -s -- "$remote_root" "$stage_bytes" "$required_stage_bytes" <<'REMOTE_SPACE_CHECK'
set -eu
stage=$1
payload_bytes=$2
required_bytes=$3
[ -d "$stage" ] && [ ! -L "$stage" ]
[ "$(stat -c '%u:%a' -- "$stage")" = 0:700 ]
filesystem=$(findmnt --noheadings --output FSTYPE --target /var/tmp)
[ -n "$filesystem" ] && [ "$filesystem" != tmpfs ] \
    || { echo 'VM /var/tmp must be backed by disk, not tmpfs' >&2; exit 1; }
available_bytes=$(df -B1 --output=avail -- "$stage" | tail -n 1 | tr -d '[:space:]')
[[ $available_bytes =~ ^[0-9]+$ && $payload_bytes =~ ^[0-9]+$ \
    && $required_bytes =~ ^[0-9]+$ ]] \
    || { echo 'invalid VM staging capacity measurement' >&2; exit 1; }
printf 'VM staging capacity: filesystem=%s available=%s payload=%s required=%s bytes\n' \
    "$filesystem" "$available_bytes" "$payload_bytes" "$required_bytes"
[ "$available_bytes" -ge "$required_bytes" ] \
    || { echo 'insufficient free space under VM /var/tmp before artifact copy' >&2; exit 28; }
REMOTE_SPACE_CHECK
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    -r "$packaging_directory" "$artifacts_directory" "$ssh_target:$remote_root/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$remote_root' '$daemon_artifact_sha256'" <<'REMOTE'
set -Eeuo pipefail
readonly root=$1
readonly artifacts="$root/artifacts"
readonly expected_daemon_sha256=$2
if [[ -e $root/packaging/systemd/homekhelper-wasm-component-worker.service \
    || -e $root/packaging/systemd/homekhelper-wasm-component-worker.socket ]]; then
    remote_worker="$artifacts/homekhelper-wasm-component-worker"
    if [[ ! -f $root/packaging/systemd/homekhelper-wasm-component-worker.service \
        || ! -f $root/packaging/systemd/homekhelper-wasm-component-worker.socket \
        || ! -f $remote_worker || -L $remote_worker || ! -x $remote_worker ]]; then
        printf '%s\n' 'guest received an incomplete component-worker package after SCP' >&2
        find "$root/packaging/systemd" "$artifacts" -maxdepth 1 -type f \
            -printf '%m %s %p\n' >&2 || true
        exit 1
    fi
    printf 'Guest received worker artifact: %s bytes\n' "$(stat --format '%s' "$remote_worker")"
fi
verify_installed_daemon_digest() {
    local installed_daemon_sha256 running_daemon_sha256 daemon_pid
    installed_daemon_sha256=$(sha256sum /usr/bin/homekhelperd | cut -d ' ' -f 1)
    daemon_pid=$(systemctl show --property MainPID --value homekhelperd.service)
    [[ $daemon_pid =~ ^[1-9][0-9]*$ ]]
    running_daemon_sha256=$(sha256sum "/proc/$daemon_pid/exe" | cut -d ' ' -f 1)
    printf 'E2E daemon SHA-256 artifact=%s installed=%s running=%s\n' \
        "$expected_daemon_sha256" "$installed_daemon_sha256" "$running_daemon_sha256"
    [[ $installed_daemon_sha256 == "$expected_daemon_sha256" ]]
    [[ $running_daemon_sha256 == "$expected_daemon_sha256" ]]
}
wait_for_homekhelperd() {
    local health
    for attempt in {1..30}; do
        if health=$(curl --silent --show-error --fail --connect-timeout 1 --max-time 2 \
            http://127.0.0.1:9080/api/v1/health 2>/dev/null) \
            && grep --fixed-strings --quiet '"status":"ok"' <<<"$health"; then
            return 0
        fi
        sleep 1
    done
    systemctl --no-pager --full status homekhelperd.service >&2 || true
    journalctl --no-pager -u homekhelperd.service -n 80 >&2 || true
    return 1
}
dump_installer_failure() {
    local status=$1 failed_line=$2 file
    printf 'installer VM assertion failed at line %s (status %s)\n' "$failed_line" "$status" >&2
    printf '\n--- guest filesystem usage ---\n' >&2
    df -hT / /tmp /var/tmp /usr >&2 || true
    df -i / /tmp /var/tmp /usr >&2 || true
    findmnt --target / >&2 || true
    findmnt --target /var/tmp >&2 || true
    lsblk --fs >&2 || true
    printf '\n--- guest kernel diagnostics ---\n' >&2
    dmesg --ctime 2>&1 | tail -n 160 >&2 || true
    journalctl --no-pager --kernel --boot -n 160 >&2 || true
    printf '\n--- installer artifact and rollback sizes ---\n' >&2
    du -sh "$root/artifacts" /usr/bin /var/tmp/homekhelper-installer-rollback.* 2>&1 | tail -n 40 >&2 || true
    systemctl --no-pager --full status homekhelper-privileged.service homekhelperd.service >&2 || true
    systemctl cat homekhelper-privileged.service homekhelperd.service >&2 || true
    journalctl --no-pager -u homekhelper-privileged.service -n 80 >&2 || true
    journalctl --no-pager -u homekhelperd.service -n 80 >&2 || true
    for file in "$root/refusal.log" "$root/upgrade-refusal.log" /var/log/homekhelper*; do
        [[ -f $file ]] || continue
        printf '\n--- %s ---\n' "$file" >&2
        tail -n 100 "$file" >&2 || true
    done
    exit "$status"
}
trap 'dump_installer_failure "$?" "$LINENO"' ERR

state_filesystem=$(findmnt --noheadings --output FSTYPE --target /var/lib)
filesystem_install_args=()
if [[ $state_filesystem == btrfs ]]; then
    expected_snapshot_filesystem=btrfs
    printf '%s\n' '/var/lib is Btrfs; verifying the production install path.'
    "$root/packaging/install-debian.sh" --artifacts "$artifacts" --enable
    btrfs subvolume show /var/lib/homekhelper
else
    expected_snapshot_filesystem=unsupported
    printf '/var/lib uses %s; verifying refusal then the explicit development override.\n' \
        "${state_filesystem:-unknown}"
    if "$root/packaging/install-debian.sh" --artifacts "$artifacts" >"$root/refusal.log" 2>&1; then
        printf '%s\n' 'installer accepted an unsupported filesystem without an explicit development override' >&2
        exit 1
    fi
    grep --fixed-strings --quiet 'HomeKhelper managed state requires Btrfs' "$root/refusal.log"
    filesystem_install_args=(--allow-unsupported-filesystem)
    "$root/packaging/install-debian.sh" --artifacts "$artifacts" \
        "${filesystem_install_args[@]}" --enable
fi
wait_for_homekhelperd
systemctl is-active --quiet homekhelper-privileged.service
systemctl is-active --quiet homekhelperd.service
verify_installed_daemon_digest
if systemctl is-active --quiet homekhelper-webdav.service; then
    printf '%s\n' 'WebDAV sidecar started without an installed share configuration' >&2
    exit 1
fi
test "$(systemctl show --property User --value homekhelperd.service)" = homekhelper
test "$(systemctl show --property Group --value homekhelperd.service)" = homekhelper
test "$(systemctl show --property User --value homekhelper-privileged.service)" = root
test "$(stat --format '%a %U %G' /mnt/homekhelper/storage)" = '750 root homekhelper'
test -S /run/homekhelper/privileged.sock
test "$(stat --format '%a %U %G' /run/homekhelper/privileged.sock)" = '660 root homekhelper'

# The installed read-only diagnostic is part of the digest-checked package transaction.
test -x /usr/bin/homekhelper-diagnostics
/usr/bin/homekhelper-diagnostics

# Missing artifacts are rejected before any replacement. The already-running install must stay
# healthy after this preflight failure.
invalid_artifacts="$root/invalid-artifacts"
install --directory --mode 0700 "$invalid_artifacts"
cp -- "$artifacts"/* "$invalid_artifacts/"
rm -- "$invalid_artifacts/corec"
installed_daemon_before=$(sha256sum /usr/bin/homekhelperd | cut -d ' ' -f 1)
if "$root/packaging/install-debian.sh" --artifacts "$invalid_artifacts" \
    "${filesystem_install_args[@]}" --enable >"$root/upgrade-refusal.log" 2>&1; then
    printf '%s\n' 'installer accepted an incomplete upgrade artifact set' >&2
    exit 1
fi
grep --fixed-strings --quiet 'missing executable artifact:' "$root/upgrade-refusal.log"
test "$(sha256sum /usr/bin/homekhelperd | cut -d ' ' -f 1)" = "$installed_daemon_before"
systemctl is-active --quiet homekhelper-privileged.service
systemctl is-active --quiet homekhelperd.service
"/usr/bin/homekhelper-diagnostics"

# Re-applying the same verified package exercises the installer upgrade/restart path and verifies
# that an existing state/database remains usable after the service replacement.
printf '%s\n' 'Guest filesystem usage before transactional upgrade:'
df -hT / /tmp /var/tmp /usr
df -i / /tmp /var/tmp /usr
findmnt --target /
findmnt --target /var/tmp
du -sh "$artifacts" /usr/bin
"$root/packaging/install-debian.sh" --artifacts "$artifacts" \
    "${filesystem_install_args[@]}" --enable
wait_for_homekhelperd
systemctl is-active --quiet homekhelper-privileged.service
systemctl is-active --quiet homekhelperd.service
verify_installed_daemon_digest
"/usr/bin/homekhelper-diagnostics"

# Keep a real systemd evaluation around the checked-in settings. The helper necessarily carries
# more exposure than the unprivileged daemon, but a future unit edit must not silently undo the
# current sandbox baseline on the supported Debian release.
printf '%s\n' 'Checking installed systemd service boundaries...'
python3 - <<'PY'
import re
import subprocess

limits = {
    'homekhelperd.service': 2.0,
    # Debian 13's systemd 257.13 scores the required rootful storage/container helper at 6.4.
    # Earlier systemd 257 builds reported 6.2 for the same unit. Rootful operations require the
    # real device/cgroup/network namespaces and host mount view; its typed protocol,
    # peer-credential check, ACL and session elevation are the confinement boundary. Keep 6.4 as
    # a hard cap so security regressions still fail this guest check across supported updates.
    'homekhelper-privileged.service': 6.4,
    'homekhelper-webdav.service': 4.0,
}
for unit, maximum in limits.items():
    output = subprocess.check_output(
        ['systemd-analyze', 'security', '--no-pager', unit], text=True
    )
    match = re.search(r'Overall exposure level for .+: ([0-9.]+)', output)
    if not match:
        raise SystemExit(f'could not determine systemd exposure for {unit}')
    actual = float(match.group(1))
    if actual > maximum:
        raise SystemExit(f'{unit} exposure {actual} exceeds {maximum}')
PY
printf '%s\n' 'Installed systemd service boundaries passed.'

# Root is intentionally not a valid helper client: the actual Linux peer-credential check must
# accept only the unprivileged daemon account even when filesystem permissions would permit root.
printf '%s\n' 'Checking root rejection by the privileged helper...'
python3 - <<'PY'
import json
import socket

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    client.settimeout(2)
    client.connect('/run/homekhelper/privileged.sock')
    # Unauthorized peers are rejected from SO_PEERCRED before the helper reads a request. Do not
    # write after connect: the server may already have sent its rejection and closed the socket,
    # making sendall() race with close and fail intermittently with BrokenPipeError.
    chunks = []
    while chunk := client.recv(4096):
        chunks.append(chunk)
    response = json.loads(b''.join(chunks))
message = response.get('rejected', {}).get('message', '')
if not isinstance(response.get('rejected'), dict) or not isinstance(message, str) or not message:
    raise SystemExit(f'privileged helper did not return a rejection: {response!r}')
PY
printf '%s\n' 'Privileged helper root rejection passed.'

health=''
for _ in $(seq 1 30); do
    if health=$(curl --fail --silent --show-error http://127.0.0.1:9080/api/v1/health 2>/dev/null) \
        && grep --fixed-strings --quiet '"status":"ok"' <<<"$health"; then
        break
    fi
    sleep 1
done
printf '%s' "$health" | grep --fixed-strings --quiet '"status":"ok"'
printf '%s' "$health" | grep --fixed-strings --quiet \
    "\"snapshot_fs\":\"$expected_snapshot_filesystem\""
REMOTE

printf '%s\n' 'Debian installer VM integration test passed.'
