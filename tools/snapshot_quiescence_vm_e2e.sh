#!/usr/bin/env bash
# Crash the privileged helper during a journaled Podman/Btrfs snapshot on a disposable VM overlay.
# This runner never opens a host block device or permits guest egress.
set -Eeuo pipefail
umask 077

: "${HOMEKHELPER_RUN_SNAPSHOT_QUIESCENCE_VM_E2E:?set to 1 to run the disposable snapshot recovery gate}"
[[ $HOMEKHELPER_RUN_SNAPSHOT_QUIESCENCE_VM_E2E == 1 ]] || exit 2
: "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set to the verified candidate for the exact worktree}"

readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly fixture_root="${HOMEKHELPER_SNAPSHOT_VM_FIXTURE_ROOT:-/var/tmp/homekhelper-runtime-cc6efc0-btrfs-20261126}"
readonly fixture_system="${HOMEKHELPER_SNAPSHOT_VM_SYSTEM_IMAGE:-$fixture_root/system-overlay.qcow2}"
readonly fixture_data="${HOMEKHELPER_SNAPSHOT_VM_DATA_IMAGE:-$fixture_root/data-btrfs.qcow2}"
readonly known_hosts="${HOMEKHELPER_SNAPSHOT_VM_KNOWN_HOSTS:-$fixture_root/known_hosts}"
readonly ssh_key="${HOMEKHELPER_SNAPSHOT_VM_SSH_KEY:-/tmp/homekhelper-debian13-final-2026/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_SNAPSHOT_VM_SSH_PORT:-2225}"
readonly verify_cpu="${HOMEKHELPER_VERIFY_CPU:-2}"
readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
readonly candidate_commit=$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")
readonly candidate_helper_sha256=$(awk '$2 == "target/debug/homekhelper-privileged" { print $1 }' \
    "$candidate_directory/artifacts.sha256")
readonly token=$(od -An -N10 -tx1 /dev/urandom | tr -d ' \n')
run_root=
system_overlay=
data_overlay=
qemu_pidfile=
serial_log=
helper_binary=
readonly guest_script="$project_root/tools/snapshot_quiescence_vm_e2e.py"
qemu_started=false
success=false

[[ $ssh_port =~ ^[0-9]+$ && $ssh_port -ge 1024 && $ssh_port -le 65535 ]] || {
    printf '%s\n' 'HOMEKHELPER_SNAPSHOT_VM_SSH_PORT must be a high TCP port.' >&2
    exit 2
}
[[ -d $candidate_directory && ! -L $HOMEKHELPER_SIGNED_CANDIDATE_DIR ]] || {
    printf '%s\n' 'The verified candidate directory must be a real directory.' >&2
    exit 2
}
[[ -f $fixture_system && ! -L $fixture_system && -f $fixture_data && ! -L $fixture_data ]] || {
    printf '%s\n' 'The prepared Debian/Btrfs QCOW2 fixture is unavailable; no image will be downloaded.' >&2
    exit 2
}
[[ -f $known_hosts && ! -L $known_hosts && -f $ssh_key && ! -L $ssh_key ]] || {
    printf '%s\n' 'The fixture SSH key or pinned known-hosts file is missing or unsafe.' >&2
    exit 2
}
[[ $candidate_commit == "$(git -C "$project_root" rev-parse HEAD)" ]] || {
    printf '%s\n' 'Verified candidate commit does not match the current HEAD.' >&2
    exit 2
}
[[ $candidate_helper_sha256 =~ ^[0-9a-f]{64}$ ]] || {
    printf '%s\n' 'Verified candidate does not contain a privileged helper digest.' >&2
    exit 2
}

"$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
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

if inventory_path.read_text(encoding="ascii") != "".join(records):
    raise SystemExit("candidate signed worktree inventory does not exactly match this checkout")
PY
}
verify_candidate_worktree

for binary in qemu-img qemu-system-x86_64 ssh scp ssh-keygen python3 sha256sum ss rg taskset tar; do
    command -v "$binary" >/dev/null || { printf 'required local tool is missing: %s\n' "$binary" >&2; exit 2; }
done
[[ -r /dev/kvm ]] || {
    printf '%s\n' 'KVM is unavailable; refusing to run this one-vCPU acceptance guest.' >&2
    exit 2
}
if ss -H -ltn "sport = :$ssh_port" | rg -q .; then
    printf 'loopback SSH port %s is already occupied; refusing to forward to another service.\n' "$ssh_port" >&2
    exit 2
fi

for image in "$fixture_system" "$fixture_data"; do
    qemu-img info --force-share --output=json -- "$image" \
        | python3 -c 'import json,sys; x=json.load(sys.stdin); sys.exit(0 if x.get("format") == "qcow2" else 1)' || {
            printf 'fixture image is not QCOW2: %s\n' "$image" >&2
            exit 2
        }
done
[[ $verify_cpu =~ ^[0-9]+$ ]] || {
    printf '%s\n' 'HOMEKHELPER_VERIFY_CPU must select one logical CPU.' >&2
    exit 2
}
ssh-keygen -F "[127.0.0.1]:$ssh_port" -f "$known_hosts" >/dev/null || {
    printf '%s\n' 'The prepared fixture has no pinned SSH key for loopback port 2225.' >&2
    exit 2
}

run_root=$(mktemp -d "/var/tmp/homekhelper-snapshot-quiescence-$token.XXXXXXXX")
system_overlay="$run_root/system.qcow2"
data_overlay="$run_root/data.qcow2"
qemu_pidfile="$run_root/qemu.pid"
serial_log="$run_root/serial.log"
helper_binary="$run_root/homekhelper-privileged"

ssh_vm() {
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" root@127.0.0.1 "$@"
}

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    if [[ $qemu_started == true && -f $qemu_pidfile && ! -L $qemu_pidfile ]]; then
        local pid executable
        pid=$(cat -- "$qemu_pidfile")
        if [[ $pid =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
            executable=$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)
            if [[ $executable == */qemu-system-x86_64 ]]; then
                kill -TERM "$pid"
                for _ in {1..20}; do
                    kill -0 "$pid" 2>/dev/null || break
                    sleep 0.25
                done
                kill -0 "$pid" 2>/dev/null && kill -KILL "$pid"
            else
                printf 'refusing to signal unexpected process recorded as QEMU pid %s\n' "$pid" >&2
                status=1
            fi
        fi
    fi
    if [[ $success == true && $status -eq 0 ]]; then
        for image_pair in "$system_overlay:$fixture_system" "$data_overlay:$fixture_data"; do
            local overlay expected_backing
            overlay=${image_pair%%:*}
            expected_backing=${image_pair#*:}
            if ! python3 - "$overlay" "$expected_backing" <<'PY'
import json
import os
import subprocess
import sys

overlay, expected_backing = sys.argv[1:]
info = json.loads(
    subprocess.run(
        ["qemu-img", "info", "--force-share", "--output=json", "--", overlay],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
)
backing = info.get("full-backing-filename") or info.get("backing-filename")
if info.get("format") != "qcow2" or not backing:
    raise SystemExit("test disk is not a QCOW2 overlay")
if not os.path.isabs(backing):
    backing = os.path.join(os.path.dirname(os.path.realpath(overlay)), backing)
if os.path.realpath(backing) != os.path.realpath(expected_backing):
    raise SystemExit("test disk backing file changed from the preselected fixture")
PY
            then
                printf 'QCOW2 backing validation failed for %s; preserving the test overlay.\n' "$overlay" >&2
                status=1
                success=false
                break
            fi
            if ! qemu-img check -- "$overlay" >/dev/null; then
                printf 'QCOW2 integrity check failed for %s; preserving the test overlay.\n' "$overlay" >&2
                status=1
                success=false
                break
            fi
        done
    fi
    if [[ $success == true && $status -eq 0 ]]; then
        rm -rf -- "$run_root"
    else
        printf 'Snapshot recovery gate stopped; preserving only its QCOW2 overlays and logs at %s\n' \
            "$run_root" >&2
        [[ $status -ne 0 ]] || status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

tar --extract --to-stdout --file "$candidate_directory/candidate-artifact.tar" \
    -- target/debug/homekhelper-privileged > "$helper_binary"
chmod 0700 "$helper_binary"
[[ $(sha256sum "$helper_binary" | cut -d ' ' -f 1) == "$candidate_helper_sha256" ]] || {
    printf '%s\n' 'Extracted helper does not match its verified candidate digest.' >&2
    exit 2
}
qemu-img create --quiet -f qcow2 -F qcow2 -b "$fixture_system" "$system_overlay"
qemu-img create --quiet -f qcow2 -F qcow2 -b "$fixture_data" "$data_overlay"

nice -n 19 taskset -c "$verify_cpu" qemu-system-x86_64 \
    -no-user-config -nodefaults \
    -name "homekhelper-snapshot-quiescence-$token" \
    -machine q35,accel=kvm -cpu host -m 4096 -smp 1 \
    -drive "file=$system_overlay,format=qcow2,if=virtio" \
    -drive "file=$data_overlay,format=qcow2,if=virtio" \
    -netdev "user,id=loopback,restrict=on,hostfwd=tcp:127.0.0.1:$ssh_port-:22" \
    -device virtio-net-pci,netdev=loopback,mac=52:54:00:12:34:56 \
    -device VGA \
    -display none -monitor none -serial "file:$serial_log" \
    -daemonize -pidfile "$qemu_pidfile"
qemu_started=true
pid=$(cat -- "$qemu_pidfile")
[[ $pid =~ ^[0-9]+$ && $(readlink -f "/proc/$pid/exe") == */qemu-system-x86_64 ]] || {
    printf '%s\n' 'QEMU did not start as the expected disposable guest process.' >&2
    exit 1
}
python3 - "$pid" "$system_overlay" "$data_overlay" "$ssh_port" "$verify_cpu" <<'PY'
import os
import sys
from pathlib import Path

pid, system_overlay, data_overlay, ssh_port, verify_cpu = sys.argv[1:]
argv = Path(f"/proc/{pid}/cmdline").read_bytes().decode().rstrip("\0").split("\0")

def values(flag):
    return [argv[index + 1] for index, value in enumerate(argv[:-1]) if value == flag]

expected_drives = {os.path.realpath(system_overlay), os.path.realpath(data_overlay)}
actual_drives = set()
for drive in values("-drive"):
    fields = dict(part.split("=", 1) for part in drive.split(",") if "=" in part)
    if fields.get("format") != "qcow2" or "file" not in fields:
        raise SystemExit("QEMU has a non-QCOW2 or pathless test drive")
    actual_drives.add(os.path.realpath(fields["file"]))
if actual_drives != expected_drives or len(values("-drive")) != 2:
    raise SystemExit("QEMU is not attached exclusively to the two test QCOW2 overlays")
if values("-smp") != ["1"]:
    raise SystemExit("QEMU does not have exactly one virtual CPU")
expected_netdev = f"user,id=loopback,restrict=on,hostfwd=tcp:127.0.0.1:{ssh_port}-:22"
if values("-netdev") != [expected_netdev]:
    raise SystemExit("QEMU network is not a single restricted loopback SSH forward")
if values("-device") != ["virtio-net-pci,netdev=loopback,mac=52:54:00:12:34:56", "VGA"]:
    raise SystemExit("QEMU has an unexpected network or video device")
if "-net" in argv or "-nic" in argv or "-smp" not in argv:
    raise SystemExit("QEMU has an unexpected legacy network or CPU option")
allowed = open(f"/proc/{pid}/status", encoding="ascii").read().split("Cpus_allowed_list:\t", 1)[1].splitlines()[0]
if allowed != verify_cpu:
    raise SystemExit(f"QEMU is not pinned to requested single host CPU {verify_cpu}")
PY

ready=false
for _ in {1..120}; do
    if ssh_vm 'systemd-detect-virt --vm | grep -Eq "^(qemu|kvm)$" && . /etc/os-release && test "$ID" = debian && test "$VERSION_ID" = 13' \
        >/dev/null 2>&1; then
        ready=true
        break
    fi
    sleep 2
done
[[ $ready == true ]] || {
    printf '%s\n' 'The disposable Debian guest did not become reachable on its pinned loopback SSH key.' >&2
    exit 1
}
ssh_vm "install -d -o root -g root -m 0700 /var/tmp/homekhelper-snapshot-quiescence-$token && printf '%s\\n' '$token' > /var/tmp/homekhelper-snapshot-quiescence-$token/.owner && chmod 0600 /var/tmp/homekhelper-snapshot-quiescence-$token/.owner"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$helper_binary" "$guest_script" root@127.0.0.1:"/var/tmp/homekhelper-snapshot-quiescence-$token/"
ssh_vm "python3 /var/tmp/homekhelper-snapshot-quiescence-$token/snapshot_quiescence_vm_e2e.py '$token' '$candidate_helper_sha256'"
ssh_vm "test -d /var/tmp/homekhelper-snapshot-quiescence-$token && test ! -L /var/tmp/homekhelper-snapshot-quiescence-$token && test \"\$(cat /var/tmp/homekhelper-snapshot-quiescence-$token/.owner)\" = '$token' && rm -rf -- /var/tmp/homekhelper-snapshot-quiescence-$token"
[[ $(git -C "$project_root" rev-parse HEAD) == "$candidate_commit" ]] || {
    printf '%s\n' 'Checkout HEAD changed while the VM gate was running.' >&2
    exit 1
}
verify_candidate_worktree
"$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
success=true
printf 'Snapshot quiescence crash recovery passed for verified candidate %s in one-vCPU Btrfs guest.\n' \
    "$candidate_commit"
