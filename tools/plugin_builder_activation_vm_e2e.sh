#!/usr/bin/env bash
# Connect the real plugin-install API and local corec builder fixture to the installed Debian
# buildd service, signed activation path, and daemon job receipt. Only touches unique /var/lib and
# systemd drop-in paths in the disposable Debian VM.
set -euo pipefail
umask 077

: "${HOMEKHELPER_RUN_PLUGIN_BUILDD_ACTIVATION_E2E:?set to 1 to run the disposable VM acceptance test}"
[[ $HOMEKHELPER_RUN_PLUGIN_BUILDD_ACTIVATION_E2E == 1 ]] || exit 2
: "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set the signed candidate directory installed in the VM}"
: "${HOMEKHELPER_VM_ROOT:?set the root of the disposable Debian VM}"

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
readonly vm_root=$(cd -- "$HOMEKHELPER_VM_ROOT" && pwd -P)
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-$vm_root/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@$ssh_host}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-$vm_root/known_hosts}"
readonly run_id=$(python3 -c 'import uuid; print(uuid.uuid4().hex)')
readonly local_root=$(mktemp -d "${TMPDIR:-/var/tmp}/homekhelper-plugin-buildd-$run_id.XXXXXX")
readonly remote_root="/var/tmp/homekhelper-plugin-buildd-$run_id"
remote_staging_created=false

cleanup() {
    local status=$?
    set +e
    if [[ $remote_staging_created == true ]]; then
        ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=yes \
            -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
            "rm -rf -- '$remote_root'" >/dev/null 2>&1
    fi
    rm -rf -- "$local_root"
    exit "$status"
}
trap cleanup EXIT

[[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] || {
    printf '%s\n' 'This fixture permits only root SSH through the disposable VM loopback forward.' >&2
    exit 2
}
[[ -r $ssh_key && -r $ssh_known_hosts ]] || {
    printf '%s\n' 'Disposable VM SSH key and pinned known-hosts file are required.' >&2
    exit 2
}
[[ -d $candidate_directory && ! -L $HOMEKHELPER_SIGNED_CANDIDATE_DIR ]] || exit 2
"$source_root/tools/candidate_artifact.sh" verify "$candidate_directory"
readonly candidate_tar="$candidate_directory/candidate-artifact.tar"

for candidate_path in target/debug/corec target/release/homekhelperd; do
    tar --extract --file "$candidate_tar" --directory "$local_root" --no-same-owner \
        --no-same-permissions -- "$candidate_path"
done
tar --extract --file "$candidate_tar" --directory "$local_root" --no-same-owner \
    --no-same-permissions -- web
readonly expected_buildd=$(tar --extract --to-stdout --file "$candidate_tar" \
    -- target/debug/homekhelper-buildd | sha256sum | cut -d ' ' -f 1)
readonly expected_corec=$(sha256sum "$local_root/target/debug/corec" | cut -d ' ' -f 1)
readonly expected_daemon=$(sha256sum "$local_root/target/release/homekhelperd" | cut -d ' ' -f 1)
[[ $(tar --extract --to-stdout --file "$candidate_tar" -- target/debug/corec | sha256sum | cut -d ' ' -f 1) == "$expected_corec" ]]
[[ $(tar --extract --to-stdout --file "$candidate_tar" -- target/release/homekhelperd | sha256sum | cut -d ' ' -f 1) == "$expected_daemon" ]]

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    bash -s -- "$expected_buildd" "$expected_corec" "$expected_daemon" <<'PREFLIGHT'
set -euo pipefail
readonly expected_buildd=$1
readonly expected_corec=$2
readonly expected_daemon=$3
readonly virtualization=$(/usr/bin/systemd-detect-virt --vm)
[[ $virtualization == qemu || $virtualization == kvm ]] || {
    printf 'Refusing non-QEMU/KVM environment: %s\n' "$virtualization" >&2
    exit 2
}
# shellcheck disable=SC1091
source /etc/os-release
[[ ${ID:-} == debian && ${VERSION_ID:-} == 13 ]] || {
    printf 'Refusing non-Debian-13 environment: ID=%s VERSION_ID=%s\n' "${ID:-}" "${VERSION_ID:-}" >&2
    exit 2
}
systemctl is-active --quiet homekhelperd.service
systemctl is-active --quiet homekhelper-privileged.service
if systemctl list-units --state=active --no-legend 'homekhelper-buildd@*.service' | grep -q .; then
    printf '%s\n' 'Refusing to overlap an active buildd job.' >&2
    exit 2
fi
curl --fail --silent --show-error http://127.0.0.1:9080/api/v1/health >/dev/null
[[ $(sha256sum /usr/bin/homekhelper-buildd | cut -d ' ' -f 1) == "$expected_buildd" ]]
[[ $(sha256sum /usr/bin/corec | cut -d ' ' -f 1) == "$expected_corec" ]]
daemon_pid=$(systemctl show homekhelperd.service -p MainPID --value)
[[ $(sha256sum "/proc/$daemon_pid/exe" | cut -d ' ' -f 1) == "$expected_daemon" ]]
PREFLIGHT

remote_staging_created=true
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "install --directory --owner root --group root --mode 0700 '$remote_root/target/debug' '$remote_root/target/release' '$remote_root/tools'"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$local_root/target/debug/corec" "$ssh_target:$remote_root/target/debug/corec"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$local_root/target/release/homekhelperd" "$ssh_target:$remote_root/target/release/homekhelperd"
scp -r -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$local_root/web" "$ssh_target:$remote_root/"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$source_root/tools/builder_service_install_e2e.py" \
    "$source_root/tools/builder_service_install_fixture.py" \
    "$source_root/tools/plugin_removal_builder_fixture.py" \
    "$ssh_target:$remote_root/tools/"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "chmod 0755 '$remote_root/target/debug/corec' '$remote_root/target/release/homekhelperd'; cd '$remote_root' && HOMEKHELPER_RUN_PLUGIN_BUILDD_ACTIVATION_E2E=1 python3 tools/builder_service_install_e2e.py"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    bash -s -- "$expected_buildd" "$expected_corec" "$expected_daemon" <<'POSTFLIGHT'
set -euo pipefail
readonly expected_buildd=$1
readonly expected_corec=$2
readonly expected_daemon=$3
systemctl is-active --quiet homekhelperd.service
systemctl is-active --quiet homekhelper-privileged.service
if systemctl list-units --state=active --no-legend 'homekhelper-buildd@*.service' | grep -q .; then
    printf '%s\n' 'A buildd job remains active after the fixture.' >&2
    exit 1
fi
curl --fail --silent --show-error http://127.0.0.1:9080/api/v1/health
daemon_pid=$(systemctl show homekhelperd.service -p MainPID --value)
[[ $(sha256sum "/proc/$daemon_pid/exe" | cut -d ' ' -f 1) == "$expected_daemon" ]]
[[ $(sha256sum /usr/bin/homekhelper-buildd | cut -d ' ' -f 1) == "$expected_buildd" ]]
[[ $(sha256sum /usr/bin/corec | cut -d ' ' -f 1) == "$expected_corec" ]]
! find /etc/systemd/system/homekhelperd.service.d -maxdepth 1 \
    -name '90-plugin-builder-e2e-*.conf' -print -quit | grep -q .
! find /etc/systemd/system/homekhelper-buildd@.service.d -maxdepth 1 \
    -name '90-plugin-builder-e2e-*.conf' -print -quit | grep -q .
! find /var/lib -maxdepth 1 -name 'homekhelper-plugin-buildd-activation-e2e-*' \
    -print -quit | grep -q .
! find /var/lib/homekhelper-snapshots -mindepth 1 -maxdepth 1 \
    -name 'plugin-builder-activation-*' -print -quit | grep -q .
POSTFLIGHT
printf '%s\n' 'PASS: installed candidate buildd/corec hashes matched before test; VM service and health were restored after the API-to-activation E2E.'
