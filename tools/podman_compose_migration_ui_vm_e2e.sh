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
readonly remote_override_snapshot="/var/tmp/homekhelper-podman-override-$token"

verify_candidate_worktree() {
    python3 - "$project_root" "$candidate_directory/worktree.txt" <<'PY'
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

root = Path(sys.argv[1])
inventory_path = Path(sys.argv[2])

def git_bytes(*args):
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, stdout=subprocess.PIPE
    ).stdout

status = git_bytes("status", "--porcelain=v1", "-z", "--untracked-files=all")
changed = set(git_bytes("diff", "--no-renames", "--name-only", "-z", "HEAD").split(b"\0"))
untracked = set(git_bytes("ls-files", "--others", "--exclude-standard", "-z").split(b"\0"))
changed.discard(b"")
untracked.discard(b"")
records = ["format homekhelper-worktree-inventory-v1\n"]
records.append(f"commit {git_bytes('rev-parse', 'HEAD').decode('ascii').strip()}\n")
records.append(f"status-sha256 {hashlib.sha256(status).hexdigest()}\n")
for raw_path in sorted(changed | untracked):
    path = root / os.fsdecode(raw_path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        records.append(f"deleted {raw_path.hex()} - -\n")
        continue
    mode = format(stat.S_IMODE(info.st_mode), "04o")
    if stat.S_ISREG(info.st_mode):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        kind = "file"
    elif stat.S_ISLNK(info.st_mode):
        digest = hashlib.sha256(os.fsencode(os.readlink(path))).hexdigest()
        kind = "symlink"
    else:
        raise SystemExit(f"cannot bind a special worktree path into the candidate: {path}")
    records.append(f"{kind} {raw_path.hex()} {mode} {digest}\n")

if inventory_path.is_symlink() or not inventory_path.is_file():
    raise SystemExit("signed candidate worktree inventory is missing or unsafe")
if inventory_path.read_text(encoding="ascii") != "".join(records):
    raise SystemExit("signed candidate worktree inventory does not exactly match this checkout")
PY
}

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
    remote_override_prepared=true
    local snapshot_q
    printf -v snapshot_q '%q' "$remote_override_snapshot"
    ssh_vm "bash -s -- $snapshot_q $token" <<'REMOTE'
set -euo pipefail
snapshot=$1
token=$2
override_directory=/etc/systemd/system/homekhelperd.service.d
override_file=$override_directory/20-homekhelper-podman-migration-e2e.conf

# Validate both the target and snapshot paths before making any changes. Never follow a
# symlink or replace a non-regular override file.
if [[ -L $override_directory || ( -e $override_directory && ! -d $override_directory ) ]]; then
    printf '%s\n' 'Refusing a symlink or non-directory systemd drop-in directory.' >&2
    exit 1
fi
if [[ -L $override_file || ( -e $override_file && ! -f $override_file ) ]]; then
    printf '%s\n' 'Refusing a symlink or non-regular Podman migration override.' >&2
    exit 1
fi
if [[ -e $snapshot || -L $snapshot ]]; then
    printf '%s\n' 'Refusing an existing Podman migration snapshot path.' >&2
    exit 1
fi

directory_existed=false
[[ ! -d $override_directory ]] || directory_existed=true
file_existed=false
original_digest=-
install -d -o root -g root -m 0700 -- "$snapshot"
printf '%s\n' "$token" >"$snapshot/owner"
chmod 0600 "$snapshot/owner"
if [[ -f $override_file ]]; then
    file_existed=true
    cp -a -- "$override_file" "$snapshot/original.conf"
    original_digest=$(sha256sum "$snapshot/original.conf" | cut -d ' ' -f 1)
fi
install -d -o root -g root -m 0700 -- "$snapshot/state.tmp"
printf '%s\n%s\n%s\n%s\n' "$token" "$directory_existed" "$file_existed" - >"$snapshot/state.tmp/fields"
printf '%s\n' "$original_digest" >"$snapshot/state.tmp/original-digest"
mv -- "$snapshot/state.tmp/fields" "$snapshot/fields"
mv -- "$snapshot/state.tmp/original-digest" "$snapshot/original-digest"
rmdir -- "$snapshot/state.tmp"

if [[ $directory_existed == false ]]; then
    mkdir -m 0755 -- "$override_directory"
fi
[[ -d $override_directory && ! -L $override_directory ]] || {
    printf '%s\n' 'The systemd drop-in directory changed after its snapshot; refusing to continue.' >&2
    exit 1
}
if [[ $file_existed == true ]]; then
    [[ -f $override_file && ! -L $override_file ]] || {
        printf '%s\n' 'The override changed after its snapshot; refusing to replace it.' >&2
        exit 1
    }
    [[ $(sha256sum "$override_file" | cut -d ' ' -f 1) == "$original_digest" ]] || {
        printf '%s\n' 'The override changed after its snapshot; refusing to replace it.' >&2
        exit 1
    }
else
    [[ ! -e $override_file && ! -L $override_file ]] || {
        printf '%s\n' 'An override appeared after the snapshot; refusing to replace it.' >&2
        exit 1
    }
fi
temporary_override=$(mktemp "$override_directory/.20-homekhelper-podman-migration-e2e.XXXXXX")
trap 'rm -f -- "$temporary_override"' EXIT
printf '[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\nEnvironment=HOMEKHELPER_BACKUP_APP_VOLUME_SNAPSHOTS=true\n' >"$temporary_override"
chown root:root "$temporary_override"
chmod 0644 "$temporary_override"
expected_digest=$(sha256sum "$temporary_override" | cut -d ' ' -f 1)
installed_identity=$(stat -c '%d:%i' "$temporary_override")
printf '%s\n%s\n%s\n%s\n' "$token" "$directory_existed" "$file_existed" "$installed_identity" >"$snapshot/fields.tmp"
mv -- "$snapshot/fields.tmp" "$snapshot/fields"
mv -f -- "$temporary_override" "$override_file"
trap - EXIT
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
REMOTE
}

restore_podman_runtime() {
    local snapshot_q
    printf -v snapshot_q '%q' "$remote_override_snapshot"
    ssh_vm "bash -s -- $snapshot_q $token" <<'REMOTE'
set -euo pipefail
snapshot=$1
token=$2
override_directory=/etc/systemd/system/homekhelperd.service.d
override_file=$override_directory/20-homekhelper-podman-migration-e2e.conf
if [[ ! -e $snapshot && ! -L $snapshot ]]; then
    exit 0
fi
[[ -d $snapshot && ! -L $snapshot ]] || {
    printf '%s\n' 'The Podman migration snapshot is not a regular directory; preserving it.' >&2
    exit 1
}
[[ -f $snapshot/owner && ! -L $snapshot/owner && $(<"$snapshot/owner") == "$token" ]] || {
    printf '%s\n' 'The Podman migration snapshot owner marker is invalid; preserving it.' >&2
    exit 1
}
if [[ ! -e $snapshot/fields || ! -e $snapshot/original-digest ]]; then
    # The override is not touched until both metadata files are atomically published.
    # An interrupted snapshot setup therefore has no target state to restore.
    rm -rf -- "$snapshot"
    exit 0
fi
[[ -f $snapshot/fields && ! -L $snapshot/fields && -f $snapshot/original-digest && ! -L $snapshot/original-digest ]] || {
    printf '%s\n' 'The Podman migration snapshot is incomplete; preserving it.' >&2
    exit 1
}
mapfile -t fields <"$snapshot/fields"
[[ ${#fields[@]} == 4 && ${fields[0]} == "$token" ]] || {
    printf '%s\n' 'The Podman migration snapshot token is invalid; preserving it.' >&2
    exit 1
}
directory_existed=${fields[1]}
file_existed=${fields[2]}
installed_identity=${fields[3]}
original_digest=$(<"$snapshot/original-digest")
[[ $directory_existed == true || $directory_existed == false ]] || exit 1
[[ $file_existed == true || $file_existed == false ]] || exit 1
expected_digest=$(printf '[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\nEnvironment=HOMEKHELPER_BACKUP_APP_VOLUME_SNAPSHOTS=true\n' | sha256sum | cut -d ' ' -f 1)
[[ $installed_identity == - || $installed_identity =~ ^[0-9]+:[0-9]+$ ]] || exit 1

if [[ -L $override_directory || ( -e $override_directory && ! -d $override_directory ) ]]; then
    printf '%s\n' 'Refusing to restore through a symlink or non-directory systemd drop-in directory.' >&2
    exit 1
fi
if [[ -L $override_file || ( -e $override_file && ! -f $override_file ) ]]; then
    printf '%s\n' 'Refusing to restore over a symlink or non-regular systemd override.' >&2
    exit 1
fi
if [[ $directory_existed == true && ! -d $override_directory ]]; then
    printf '%s\n' 'The pre-existing systemd drop-in directory disappeared; preserving snapshot.' >&2
    exit 1
fi

current_digest=-
current_identity=-
temporary_restore=
cleanup_restore_temp() {
    [[ -z $temporary_restore ]] || rm -f -- "$temporary_restore"
}
trap cleanup_restore_temp EXIT
if [[ -f $override_file ]]; then
    current_digest=$(sha256sum "$override_file" | cut -d ' ' -f 1)
    current_identity=$(stat -c '%d:%i' "$override_file")
fi
owned_override=false
if [[ $installed_identity != - && $current_identity == "$installed_identity" ]]; then
    [[ $current_digest == "$expected_digest" ]] || {
        printf '%s\n' 'The test override was modified during the run; refusing to overwrite it.' >&2
        exit 1
    }
    owned_override=true
fi
if [[ $file_existed == true ]]; then
    [[ -f $snapshot/original.conf && ! -L $snapshot/original.conf ]] || {
        printf '%s\n' 'The pre-existing override backup is missing or unsafe; preserving snapshot.' >&2
        exit 1
    }
    [[ $(sha256sum "$snapshot/original.conf" | cut -d ' ' -f 1) == "$original_digest" ]] || {
        printf '%s\n' 'The pre-existing override backup failed its digest check; preserving snapshot.' >&2
        exit 1
    }
    if [[ $owned_override == true || $current_digest == - ]]; then
        if [[ ! -d $override_directory ]]; then
            mkdir -m 0755 -- "$override_directory"
        fi
        [[ -d $override_directory && ! -L $override_directory ]] || {
            printf '%s\n' 'The systemd drop-in directory changed during cleanup; preserving snapshot.' >&2
            exit 1
        }
        temporary_restore=$(mktemp "$override_directory/.20-homekhelper-podman-migration-restore.XXXXXX")
        cp -a -- "$snapshot/original.conf" "$temporary_restore"
        mv -f -- "$temporary_restore" "$override_file"
    elif [[ $current_digest != "$original_digest" ]]; then
        printf '%s\n' 'The override was changed externally; refusing to overwrite it.' >&2
        exit 1
    fi
else
    if [[ $owned_override == true ]]; then
        rm -- "$override_file"
    elif [[ $current_digest != - ]]; then
        printf '%s\n' 'A different override appeared during the test; refusing to delete it.' >&2
        exit 1
    fi
fi
systemctl daemon-reload
systemctl restart homekhelperd.service
systemctl is-active --quiet homekhelperd.service
for attempt in 1 2 3 4 5; do
    curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null && break
    sleep 1
done
curl --fail --silent --show-error http://127.0.0.1:9080/api/v1/health >/dev/null
if [[ $directory_existed == false && -d $override_directory && ! -L $override_directory ]]; then
    rmdir -- "$override_directory" 2>/dev/null || true
fi
rm -rf -- "$snapshot"
REMOTE
}

scp_vm() {
    scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "${HOMEKHELPER_VM_SSH_PORT:-2222}" "$@"
}

nice -n 19 taskset -c "${HOMEKHELPER_VERIFY_CPU:-2}" "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
verify_candidate_worktree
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
remote_override_prepared=false
cleanup() {
    local exit_status=$?
    trap - EXIT INT TERM
    if [[ $remote_override_prepared == true ]]; then
        if restore_podman_runtime; then
            remote_override_prepared=false
        else
            printf 'Failed to restore the Podman runtime override. Recovery snapshot retained at %s\n' \
                "$remote_override_snapshot" >&2
            [[ $exit_status -ne 0 ]] || exit_status=1
        fi
    fi
    if [[ $remote_started == false || $remote_completed == true ]]; then
        ssh_vm "test -d '$remote_root' && test ! -L '$remote_root' && rm -rf -- '$remote_root'" >/dev/null 2>&1 || true
    else
        printf 'Preserving uploaded acceptance harness in guest: %s\n' "$remote_root" >&2
    fi
    exit "$exit_status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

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
verify_candidate_worktree
printf 'Podman multi-service Compose migration passed on signed candidate %s.\n' "$candidate_commit"
