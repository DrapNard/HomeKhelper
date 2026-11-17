#!/usr/bin/env bash
# Full TPM-backed LUKS boot-unlock lifecycle in a new offline Debian VM.
# Formatting and loop-device setup happen inside the guest; no host block device is used.
set -euo pipefail

: "${HOMEKHELPER_RUN_LUKS_BOOT_UNLOCK_VM_E2E:?set to 1 to run the disposable TPM lifecycle test}"
[[ $HOMEKHELPER_RUN_LUKS_BOOT_UNLOCK_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_LUKS_BOOT_UNLOCK_VM_E2E must be 1' >&2
    exit 2
}

readonly source_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly vm_root="${HOMEKHELPER_LUKS_BOOT_VM_ROOT:-/var/tmp/homekhelper-luksboot-e2e-${UID}-$$}"
readonly vm_name="homekhelper-luksboot-e2e-${UID}-$$"
readonly ssh_port="${HOMEKHELPER_LUKS_BOOT_SSH_PORT:-2287}"
readonly ssh_target='root@127.0.0.1'
readonly ssh_key="$vm_root/id_ed25519"
readonly known_hosts="$vm_root/known_hosts"
readonly base_image="${HOMEKHELPER_VM_BASE_IMAGE:-/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record-linux-current-source-20261111/primary-vm-attempt2/debian-13-genericcloud-amd64.qcow2}"
readonly base_image_sha256="${HOMEKHELPER_VM_BASE_IMAGE_SHA256:-de9d63f5e5ec5927d7548bc05b6043b87457b8c1cb9bcb95365168e8d0293b4f}"
readonly release_metadata="${HOMEKHELPER_DEBIAN_METADATA_DIR:-/var/tmp/homekhelper-acl-debian13}"
readonly helper_binary="$source_root/target/debug/homekhelper-privileged"
readonly service_unit="$source_root/packaging/systemd/homekhelper-privileged.service"
readonly boot_unit="$source_root/packaging/systemd/homekhelper-luks-boot@.service"
package_root=''
package_dir=''
readonly guest_stage='/var/tmp/homekhelper-luks-boot-e2e'
vm_started=0
success=0

[[ $vm_root == /var/tmp/homekhelper-luksboot-e2e-* ]] || {
    printf 'refusing VM root outside dedicated /var/tmp prefix: %s\n' "$vm_root" >&2
    exit 2
}
[[ ! -e $vm_root && ! -L $vm_root ]] || {
    printf 'refusing to replace existing disposable VM root: %s\n' "$vm_root" >&2
    exit 2
}
[[ -f $base_image && ! -L $base_image ]] || {
    printf 'Debian 13 offline QCOW2 is missing or unsafe: %s\n' "$base_image" >&2
    exit 1
}
[[ $base_image_sha256 =~ ^[[:xdigit:]]{64}$ ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_BASE_IMAGE_SHA256 must be a 64-character digest' >&2
    exit 2
}
actual_base_sha256=$(sha256sum -- "$base_image" | cut -d ' ' -f 1)
[[ ${actual_base_sha256,,} == ${base_image_sha256,,} ]] || {
    printf '%s\n' 'Debian QCOW2 SHA256 does not match the pinned expected value' >&2
    exit 1
}
qemu-img check --output=json -- "$base_image" | python3 -c '
import json, sys
image = json.load(sys.stdin)
if image.get("format") != "qcow2" or image.get("check-errors") != 0:
    raise SystemExit("Debian base QCOW2 is not a clean standalone image")
'
python3 - "$base_image" <<'PY'
import os, pathlib, sys
source = pathlib.Path(sys.argv[1]).stat()
identity = (source.st_dev, source.st_ino)
for process in os.listdir('/proc'):
    if not process.isdecimal():
        continue
    try:
        descriptors = list((pathlib.Path('/proc') / process / 'fd').iterdir())
    except OSError:
        continue
    for descriptor in descriptors:
        try:
            current = descriptor.stat()
        except OSError:
            continue
        if (current.st_dev, current.st_ino) == identity:
            raise SystemExit(f"Debian base image is currently open by process {process}")
PY

ssh_vm() {
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
}

apply_json() {
    ssh_vm /usr/bin/homekhelper-privileged apply
}

apply_with_one_key() {
    local template=$1 field=$2 key_hex=$3
    printf '%s' "$key_hex" | python3 -c '
import json, sys
request = json.loads(sys.argv[1])
operation = next(iter(request.values()))
operation["command"][sys.argv[2]] = list(bytes.fromhex(sys.stdin.read()))
print(json.dumps(request))
' "$template" "$field" | apply_json
}

apply_with_two_keys() {
    local template=$1 old_key_hex=$2 new_key_hex=$3
    printf '%s\n%s\n' "$old_key_hex" "$new_key_hex" | python3 -c '
import json, sys
old_key, new_key = (bytes.fromhex(line) for line in sys.stdin.read().splitlines())
command = next(iter(json.loads(sys.argv[1]).values()))["command"]
command["old_key"] = list(old_key)
command["new_key"] = list(new_key)
print(json.dumps({"luks_rotate_key": {"command": command}}))
' "$template" | apply_json
}

wait_for_ssh() {
    for _ in $(seq 1 90); do
        ssh-keyscan -T 1 -p "$ssh_port" 127.0.0.1 > "$known_hosts" 2>/dev/null || true
        if ssh_vm true >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    return 1
}

reboot_guest() {
    ssh_vm 'systemctl reboot' >/dev/null 2>&1 || true
    local disconnected=0
    for _ in $(seq 1 90); do
        if ssh_vm true >/dev/null 2>&1; then
            if (( disconnected )); then return 0; fi
        else
            disconnected=1
        fi
        sleep 1
    done
    printf '%s\n' 'Debian guest did not return over loopback SSH after reboot' >&2
    return 1
}

verify_boot_unlock_after_reboot() {
    local message=$1
    if ssh_vm "for attempt in \$(seq 1 60); do
      result=\$(systemctl show homekhelper-luks-boot@archive.service --property=Result --value)
      active=\$(systemctl show homekhelper-luks-boot@archive.service --property=ActiveState --value)
      if test -b /dev/mapper/$guest_mapper \\
        && mountpoint -q /mnt/homekhelper/storage/archive \\
        && grep -q mounted-before-reboot /mnt/homekhelper/storage/archive/boot-marker \\
        && test \"\$result\" = success; then exit 0; fi
      if test \"\$active\" = failed; then exit 1; fi
      sleep 1
    done
    exit 1"; then
        return 0
    fi
    printf 'boot-unlock verification failed after %s; guest diagnostics follow:\n' "$message" >&2
    ssh_vm 'systemctl --no-pager status homekhelper-luks-boot@archive.service || true
      journalctl --no-pager --unit=homekhelper-luks-boot@archive.service --boot || true
      systemctl show homekhelper-luks-boot@archive.service --property=Result --value || true
      ls -la /dev/mapper || true
      mountpoint /mnt/homekhelper/storage/archive || true
      cat /var/lib/homekhelper-privileged/luks-boot/registry.json || true' >&2 || true
    return 1
}

cleanup() {
    local status=$?
    trap - EXIT
    if (( vm_started )); then
        ssh_vm 'systemctl poweroff' >/dev/null 2>&1 || true
        for _ in $(seq 1 60); do
            [[ ! -s $vm_root/qemu.pid ]] || ! kill -0 "$(<"$vm_root/qemu.pid")" 2>/dev/null && break
            sleep 1
        done
        if [[ -s $vm_root/qemu.pid ]] && kill -0 "$(<"$vm_root/qemu.pid")" 2>/dev/null; then
            kill "$(<"$vm_root/qemu.pid")" 2>/dev/null || true
        fi
        if [[ -s $vm_root/swtpm.pid ]] && kill -0 "$(<"$vm_root/swtpm.pid")" 2>/dev/null; then
            kill "$(<"$vm_root/swtpm.pid")" 2>/dev/null || true
        fi
    fi
    rm -rf -- "$package_root"
    if (( status == 0 && success )); then
        rm -rf -- "$vm_root"
        printf '%s\n' 'LUKS boot-unlock TPM VM lifecycle passed; disposable VM and TPM state removed.'
    else
        printf 'LUKS boot-unlock VM failed; QEMU/swtpm stopped and diagnostics retained at %s\n' \
            "$vm_root" >&2
    fi
    exit "$status"
}
package_root=$(mktemp -d /var/tmp/homekhelper-luks-debs.XXXXXXXX)
package_dir="$package_root/packages"
trap cleanup EXIT

python3 "$source_root/tools/debian_offline_bundle.py" trixie "$package_dir" \
    --metadata-dir "$release_metadata" cryptsetup-bin e2fsprogs \
    libtss2-esys-3.0.2-0t64 libtss2-rc0t64
tar --create --gzip --file="$package_root/packages.tar.gz" -C "$package_root" packages

CARGO_BUILD_JOBS=1 cargo build --offline --locked --jobs 1 -p homekhelper-privileged
[[ -x $helper_binary ]] || { printf 'missing test helper binary: %s\n' "$helper_binary" >&2; exit 1; }

HOMEKHELPER_PROVISION_VM=1 \
HOMEKHELPER_VM_ROOT="$vm_root" \
HOMEKHELPER_VM_NAME="$vm_name" \
HOMEKHELPER_VM_HOSTNAME="$vm_name" \
HOMEKHELPER_VM_ENABLE_TPM2=1 \
HOMEKHELPER_VM_IMAGE_MODE=offline \
HOMEKHELPER_VM_BASE_IMAGE="$base_image" \
HOMEKHELPER_VM_BASE_IMAGE_SHA256="$actual_base_sha256" \
HOMEKHELPER_VM_DISK_SIZE=8G \
HOMEKHELPER_VM_SSH_PORT="$ssh_port" \
HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=0 \
"$source_root/tools/provision_debian13_vm.sh"
vm_started=1

pid=$(<"$vm_root/qemu.pid")
python3 - "$pid" <<'PY'
import pathlib, sys
args = pathlib.Path(f"/proc/{sys.argv[1]}/cmdline").read_bytes().split(b"\0")
assert b"-smp" in args and args[args.index(b"-smp") + 1] == b"1", "VM must have one vCPU"
nic = next((arg for arg in args if arg.startswith(b"user,")), b"")
assert b"restrict=on" in nic, "guest network must remain restricted"
assert any(b"swtpm.sock" in arg for arg in args), "VM must use fresh disposable swtpm state"
PY
wait_for_ssh || { printf '%s\n' 'new offline Debian TPM VM did not accept SSH' >&2; exit 1; }

ssh_vm "install --directory --mode=0700 '$guest_stage'"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$helper_binary" "$service_unit" "$boot_unit" "$package_root/packages.tar.gz" \
    "$ssh_target:$guest_stage"

ssh_vm "bash -s -- '$guest_stage'" <<'REMOTE'
set -euo pipefail
stage=$1
test -c /dev/tpm0 && test -c /dev/tpmrm0
command -v systemd-creds >/dev/null
mkdir -p /etc/homekhelper
tar --extract --gzip --file="$stage/packages.tar.gz" -C "$stage"
cd "$stage/packages"
sha256sum --check SHA256SUMS
declare -a packages_to_install=()
for package in ./*.deb; do
  package_name=$(dpkg-deb --field "$package" Package)
  package_status=$(dpkg-query -W -f='${db:Status-Status}' "$package_name" 2>/dev/null || true)
  if [[ $package_status != installed ]]; then packages_to_install+=("$package"); fi
done
if ((${#packages_to_install[@]})); then dpkg --unpack "${packages_to_install[@]}"; fi
dpkg --configure -a
command -v /usr/sbin/cryptsetup >/dev/null
command -v /usr/sbin/mkfs.ext4 >/dev/null
tpm_report=$(systemd-analyze has-tpm2 || true)
printf 'systemd-analyze has-tpm2: %s\n' "$tpm_report"
for capability in driver system subsystem libraries; do
  if ! grep -Fqx "+$capability" <<<"$tpm_report"; then
    printf 'systemd-analyze does not report TPM2 %s support\n' "$capability" >&2
    exit 1
  fi
done
printf '%s' 'disposable HomeKhelper TPM probe' | \
  systemd-creds encrypt --with-key=tpm2 --name=homekhelper-luks-probe - \
    /var/tmp/homekhelper-luks-probe.cred
systemd-creds decrypt --with-key=tpm2 --name=homekhelper-luks-probe \
  /var/tmp/homekhelper-luks-probe.cred - | \
  cmp - <(printf '%s' 'disposable HomeKhelper TPM probe')
rm -f -- /var/tmp/homekhelper-luks-probe.cred
groupadd --system homekhelper 2>/dev/null || true
id homekhelper >/dev/null 2>&1 || useradd --system --gid homekhelper --home-dir /var/lib/homekhelper \
  --no-create-home --shell /usr/sbin/nologin homekhelper
install --owner=root --group=root --mode=0755 "$stage/homekhelper-privileged" \
  /usr/bin/homekhelper-privileged
install --owner=root --group=root --mode=0644 "$stage/homekhelper-privileged.service" \
  /etc/systemd/system/homekhelper-privileged.service
install --owner=root --group=root --mode=0644 "$stage/homekhelper-luks-boot@.service" \
  /etc/systemd/system/homekhelper-luks-boot@.service
install --directory --owner=root --group=root --mode=0700 /var/lib/homekhelper-privileged
truncate --size 256M /var/tmp/homekhelper-luks-boot-e2e.img
modprobe loop || true
udevadm settle --timeout=10 || true
if [[ ! -b /dev/loop7 ]]; then mknod /dev/loop7 b 7 7; fi
chmod 0600 /dev/loop7
cat > /etc/systemd/system/homekhelper-luks-e2e-loop.service <<'UNIT'
[Unit]
Description=Disposable HomeKhelper LUKS VM loop test device
DefaultDependencies=no
After=local-fs-pre.target
Before=homekhelper-luks-boot@archive.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/usr/sbin/modprobe loop
ExecStart=/usr/sbin/losetup /dev/loop7 /var/tmp/homekhelper-luks-boot-e2e.img
ExecStop=/usr/sbin/losetup --detach /dev/loop7

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable homekhelper-luks-e2e-loop.service homekhelper-privileged.service
systemctl start homekhelper-luks-e2e-loop.service
if ! systemctl start homekhelper-privileged.service; then
  systemctl status --no-pager homekhelper-privileged.service >&2 || true
  journalctl --no-pager --unit=homekhelper-privileged.service --boot >&2 || true
  exit 1
fi
test -b /dev/loop7
test "$(losetup --noheadings --output BACK-FILE /dev/loop7)" = /var/tmp/homekhelper-luks-boot-e2e.img
REMOTE

guest_identity=$(ssh_vm "python3 -c 'import os; st=os.stat(\"/dev/loop7\"); print(f\"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}\")'")
guest_mapper='hkh-loop7'
old_secret_ref='archive-key-v1'
new_secret_ref='archive-key-v2'
key_hex=$(openssl rand -hex 32)
new_key_hex=$(openssl rand -hex 32)

format_request=$(python3 - "$guest_identity" <<'PY'
import json, sys
print(json.dumps({"luks_format":{"command":{"device":"/dev/loop7", "device_identity":sys.argv[1],
    "key":[], "confirmation":"FORMAT LUKS /dev/loop7"}}}))
PY
)
apply_with_one_key "$format_request" key "$key_hex"

open_request=$(python3 - "$guest_identity" <<'PY'
import json, sys
print(json.dumps({"luks_open":{"command":{"device":"/dev/loop7", "device_identity":sys.argv[1],
    "mapper":"hkh-loop7", "key":[]}}}))
PY
)
apply_with_one_key "$open_request" key "$key_hex"
ssh_vm '/usr/sbin/mkfs.ext4 -F /dev/mapper/hkh-loop7' >/dev/null
filesystem_uuid=$(ssh_vm '/usr/sbin/blkid --output value --match-tag UUID /dev/mapper/hkh-loop7')
ssh_vm /usr/bin/homekhelper-privileged apply <<REMOTE
{"luks_close":{"command":{"device":"/dev/loop7","device_identity":"$guest_identity","mapper":"$guest_mapper"}}}
REMOTE

mount_request=$(python3 - "$guest_identity" "$filesystem_uuid" <<'PY'
import json, sys
print(json.dumps({"luks_open_and_mount":{"command":{"device":"/dev/loop7", "device_identity":sys.argv[1],
    "mapper":"hkh-loop7", "key":[], "mount":{"id":"archive", "filesystem_uuid":sys.argv[2], "filesystem":"ext4"}}}}))
PY
)
apply_with_one_key "$mount_request" key "$key_hex"
ssh_vm 'printf "mounted-before-reboot\n" > /mnt/homekhelper/storage/archive/boot-marker'

provision_request=$(python3 - "$guest_identity" "$filesystem_uuid" <<'PY'
import json, sys
print(json.dumps({"enable_luks_boot_unlock":{"command":{"id":"archive", "device":"/dev/loop7",
    "device_identity":sys.argv[1], "mapper":"hkh-loop7", "secret_key":"archive-key-v1", "key":[],
    "mount":{"id":"archive", "filesystem_uuid":sys.argv[2], "filesystem":"ext4"},
    "confirmation":"ENABLE LUKS BOOT UNLOCK archive ON /dev/loop7 MOUNT archive"}}}))
PY
)
apply_with_one_key "$provision_request" key "$key_hex"
ssh_vm 'systemctl is-enabled --quiet homekhelper-luks-boot@archive.service \
  && test -s /var/lib/homekhelper-privileged/luks-boot/credentials/archive.cred \
  && test -s /var/lib/homekhelper-privileged/luks-boot/registry.json'
printf '%s' "$key_hex" | ssh_vm 'python3 -c '\''import pathlib,sys; key=bytes.fromhex(sys.stdin.read()); root=pathlib.Path("/var/lib/homekhelper-privileged/luks-boot"); assert all(key not in p.read_bytes() for p in root.rglob("*") if p.is_file())'\'''

ssh_vm /usr/bin/homekhelper-privileged apply <<'REMOTE'
{"unmount_storage":{"command":{"id":"archive"}}}
REMOTE
ssh_vm /usr/bin/homekhelper-privileged apply <<REMOTE
{"luks_close":{"command":{"device":"/dev/loop7","device_identity":"$guest_identity","mapper":"$guest_mapper"}}}
REMOTE
reboot_guest
verify_boot_unlock_after_reboot 'initial provision'

ssh_vm /usr/bin/homekhelper-privileged apply <<'REMOTE'
{"unmount_storage":{"command":{"id":"archive"}}}
REMOTE
ssh_vm /usr/bin/homekhelper-privileged apply <<REMOTE
{"luks_close":{"command":{"device":"/dev/loop7","device_identity":"$guest_identity","mapper":"$guest_mapper"}}}
REMOTE

rotate_request=$(python3 - "$guest_identity" "$old_secret_ref" "$new_secret_ref" <<'PY'
import json, sys
print(json.dumps({"luks_rotate_key":{"command":{"device":"/dev/loop7", "device_identity":sys.argv[1],
    "old_secret_key":sys.argv[2], "new_secret_key":sys.argv[3], "old_key":[], "new_key":[],
    "confirmation":"ROTATE LUKS KEY /dev/loop7"}}}))
PY
)
apply_with_two_keys "$rotate_request" "$key_hex" "$new_key_hex"
ssh_vm 'test -s /var/lib/homekhelper-privileged/luks-boot/credentials/archive.cred \
  && grep -q "archive-key-v2" /var/lib/homekhelper-privileged/luks-boot/registry.json \
  && ! grep -q "archive-key-v1" /var/lib/homekhelper-privileged/luks-boot/registry.json'
reboot_guest
verify_boot_unlock_after_reboot 'key rotation'

revoke_request=$(python3 - "$guest_identity" <<'PY'
import json, sys
print(json.dumps({"disable_luks_boot_unlock":{"command":{"id":"archive", "mount_id":"archive",
    "device":"/dev/loop7", "device_identity":sys.argv[1],
    "confirmation":"DISABLE LUKS BOOT UNLOCK archive ON /dev/loop7 MOUNT archive"}}}))
PY
)
printf '%s' "$revoke_request" | apply_json
ssh_vm 'test ! -e /var/lib/homekhelper-privileged/luks-boot/credentials/archive.cred \
  && ! grep -q "archive" /var/lib/homekhelper-privileged/luks-boot/registry.json \
  && ! systemctl is-enabled --quiet homekhelper-luks-boot@archive.service'
ssh_vm /usr/bin/homekhelper-privileged apply <<'REMOTE'
{"unmount_storage":{"command":{"id":"archive"}}}
REMOTE
ssh_vm /usr/bin/homekhelper-privileged apply <<REMOTE
{"luks_close":{"command":{"device":"/dev/loop7","device_identity":"$guest_identity","mapper":"$guest_mapper"}}}
REMOTE
reboot_guest
ssh_vm "test ! -e /dev/mapper/$guest_mapper \
  && ! mountpoint -q /mnt/homekhelper/storage/archive \
  && ! systemctl is-enabled --quiet homekhelper-luks-boot@archive.service"

success=1
