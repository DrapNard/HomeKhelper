#!/usr/bin/env bash
# Run the real installed-candidate Podman/Btrfs Compose migration scenario in a disposable
# Debian 13 QCOW guest. Test files and temporary sparse loop images stay inside the guest.
set -euo pipefail
umask 077

: "${HOMEKHELPER_RUN_PODMAN_COMPOSE_MIGRATION_UI_VM_E2E:?set to 1 to run the disposable VM acceptance gate}"
[[ $HOMEKHELPER_RUN_PODMAN_COMPOSE_MIGRATION_UI_VM_E2E == 1 ]] || exit 2
: "${HOMEKHELPER_VM_ROOT:?set the disposable Debian VM directory}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the disposable VM administrator password}"
: "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set the installed signed candidate directory}"

readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly vm_root=$(cd -- "$HOMEKHELPER_VM_ROOT" && pwd -P)
readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-$vm_root/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-$vm_root/known_hosts}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@127.0.0.1}"
readonly token=$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
readonly remote_root="/var/tmp/homekhelper-podman-compose-migration-$token"

[[ ${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1} == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] || {
    printf '%s\n' 'This acceptance runner permits only a loopback SSH forward to the disposable VM.' >&2
    exit 2
}
[[ -f $ssh_key && ! -L $ssh_key && -f $ssh_known_hosts && ! -L $ssh_known_hosts ]] || {
    printf '%s\n' 'VM root must contain its SSH key and pinned known-hosts file.' >&2
    exit 2
}
[[ -d $candidate_directory && ! -L $candidate_directory ]] || exit 2
candidate_commit=$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")
[[ -n $candidate_commit && $candidate_commit == "$(git -C "$project_root" rev-parse HEAD)" ]] || {
    printf '%s\n' 'Signed candidate commit does not match the checkout.' >&2
    exit 2
}

ssh_vm() {
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "${HOMEKHELPER_VM_SSH_PORT:-2222}" \
        "$ssh_target" "$@"
}

prepare_podman_runtime() {
    ssh_vm "set -eu
override_directory=/etc/systemd/system/homekhelperd.service.d
override_file=\$override_directory/20-homekhelper-podman-migration-e2e.conf
install --directory --mode 0755 \"\$override_directory\"
printf '[Service]\\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\\nEnvironment=HOMEKHELPER_BACKUP_APP_VOLUME_SNAPSHOTS=true\\n' > \"\$override_file\"
chmod 0644 \"\$override_file\"
systemctl daemon-reload
systemctl restart homekhelperd.service
systemctl is-active --quiet homekhelperd.service
for attempt in 1 2 3 4 5; do
    curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null && break
    sleep 1
done
curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null
if ! podman image inspect --format '{{.Digest}}' nginx:1.27.3-alpine >/dev/null 2>&1; then
    docker image inspect nginx:1.27.3-alpine >/dev/null
    docker image save nginx:1.27.3-alpine | podman load
fi
podman image inspect --format '{{.Digest}}' nginx:1.27.3-alpine >/dev/null
"
}

scp_vm() {
    scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "${HOMEKHELPER_VM_SSH_PORT:-2222}" "$@"
}

nice -n 19 taskset -c "${HOMEKHELPER_VERIFY_CPU:-2}" "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
ssh_vm 'virt=$(systemd-detect-virt --vm); case "$virt" in qemu|kvm) ;; *) exit 1 ;; esac; . /etc/os-release; test "$ID" = debian && test "$VERSION_ID" = 13'
ssh_vm 'command -v podman >/dev/null && command -v chromium >/dev/null && command -v mkfs.btrfs >/dev/null && systemctl is-active --quiet homekhelperd.service && systemctl is-active --quiet homekhelper-privileged.service'

# Install the exact cryptographically verified candidate before running Chromium. Checking only
# the archive signature is insufficient: the VM may still be serving its previous daemon and its
# compile-time-embedded web assets. This installer consumes the candidate artifacts and does not
# run Cargo in the repository; offline mode prevents it from reaching the external network.
printf 'Installing signed candidate %s in the disposable Debian guest before browser testing.\n' "$candidate_commit"
HOMEKHELPER_VM_ROOT="$vm_root" \
HOMEKHELPER_VM_SSH_PORT="$ssh_port" \
HOMEKHELPER_VM_SSH_HOST=127.0.0.1 \
HOMEKHELPER_VM_SSH_TARGET="$ssh_target" \
HOMEKHELPER_VM_KNOWN_HOSTS="$ssh_known_hosts" \
HOMEKHELPER_VM_OFFLINE=1 \
HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory" \
    "$project_root/tools/install_vm_e2e.sh"

expected_daemon_sha256=$(awk '$2 == "target/debug/homekhelperd" { print $1 }' \
    "$candidate_directory/artifacts.sha256")
expected_app_sha256=$(tar --extract --to-stdout --file "$candidate_directory/candidate-artifact.tar" \
    web/app.js | sha256sum | cut -d ' ' -f 1)
[[ $expected_daemon_sha256 =~ ^[0-9a-f]{64}$ && $expected_app_sha256 =~ ^[0-9a-f]{64}$ ]] || {
    printf '%s\n' 'Signed candidate omitted a valid daemon or web application digest.' >&2
    exit 2
}
ssh_vm "set -eu
pid=\$(systemctl show --property MainPID --value homekhelperd.service)
installed=\$(sha256sum /usr/bin/homekhelperd | cut -d ' ' -f 1)
running=\$(sha256sum \"/proc/\$pid/exe\" | cut -d ' ' -f 1)
served=\$(curl --fail --silent --show-error http://127.0.0.1:9080/app.js | sha256sum | cut -d ' ' -f 1)
printf 'Candidate daemon SHA-256 expected=%s installed=%s running=%s\\n' '$expected_daemon_sha256' \"\$installed\" \"\$running\"
printf 'Candidate web/app.js SHA-256 expected=%s served=%s\\n' '$expected_app_sha256' \"\$served\"
test \"\$installed\" = '$expected_daemon_sha256'
test \"\$running\" = '$expected_daemon_sha256'
test \"\$served\" = '$expected_app_sha256'
"
ssh_vm "test ! -e '$remote_root' && test ! -L '$remote_root' && install -d -o root -g root -m 0700 '$remote_root'"
scp_vm "$project_root/tools/podman_compose_migration_ui_browser_e2e.py" \
    "$project_root/tools/storage_migration_ui_browser_e2e.py" \
    "$project_root/tools/ui_browser_vm_e2e.py" "$ssh_target:$remote_root/"

remote_started=false
remote_completed=false
cleanup_upload() {
    if [[ $remote_started == false || $remote_completed == true ]]; then
        ssh_vm "test -d '$remote_root' && test ! -L '$remote_root' && rm -rf -- '$remote_root'" >/dev/null 2>&1 || true
    else
        printf 'Preserving uploaded acceptance harness in guest: %s\n' "$remote_root" >&2
    fi
}
trap cleanup_upload EXIT

ensure_integration_admin() {
    local remote_script
    remote_script=$(cat <<'PY'
import json
import subprocess
import sys
import urllib.error
import urllib.request

password = sys.stdin.read()
base_url = "http://127.0.0.1:9080"

def post(path, payload):
    request = urllib.request.Request(
        base_url + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={"content-type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code

login = {"username": "integration-admin", "password": password}
status = post("/api/v1/auth/login", login)
if status == 200:
    print("Disposable integration administrator login is ready.")
    raise SystemExit(0)
if status != 401:
    raise SystemExit(f"Initial integration administrator login returned HTTP {status}.")

bootstrap = {
    **login,
    "display_name": "Disposable Podman E2E Administrator",
}
status = post("/api/v1/auth/bootstrap", bootstrap)
if status == 201:
    print("Disposable integration administrator bootstrapped.")
elif status == 400:
    subprocess.run(
        [
            "/usr/bin/homectl",
            "recovery",
            "reset-password",
            "integration-admin",
            "--state-path",
            "/var/lib/homekhelper/homekhelper.db",
            "--i-understand-this-resets-local-access",
        ],
        input=password.encode("utf-8"),
        check=True,
        stdout=subprocess.DEVNULL,
    )
    print("Disposable integration administrator recovered locally.")
else:
    raise SystemExit(f"Integration administrator bootstrap returned HTTP {status}.")

status = post("/api/v1/auth/login", login)
if status != 200:
    raise SystemExit(f"Integration administrator login after setup returned HTTP {status}.")
PY
)
    printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" |
        ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
            -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" \
            "$ssh_target" "python3 -c $(printf '%q' "$remote_script")"
}

printf 'Running Podman multi-service migration against signed candidate %s. The image must already be present in the guest.\n' "$candidate_commit"
prepare_podman_runtime
ensure_integration_admin
remote_started=true
printf '%s\0' "$HOMEKHELPER_VM_ADMIN_PASSWORD" |
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "${HOMEKHELPER_VM_SSH_PORT:-2222}" "$ssh_target" \
        "bash -c 'IFS= read -r -d \"\" HOMEKHELPER_UI_PASSWORD; export HOMEKHELPER_UI_PASSWORD HOMEKHELPER_RUN_PODMAN_COMPOSE_MIGRATION_UI_VM_E2E=1; exec python3 \"$remote_root/podman_compose_migration_ui_browser_e2e.py\"'"
remote_completed=true
nice -n 19 taskset -c "${HOMEKHELPER_VERIFY_CPU:-2}" "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
printf 'Podman multi-service Compose migration passed on signed candidate %s.\n' "$candidate_commit"
