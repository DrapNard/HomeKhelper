#!/usr/bin/env bash
# Exercise backup.removable against an explicitly attached disposable USB QCOW2 in a Debian VM.
set -euo pipefail
: "${HOMEKHELPER_BACKUP_REMOVABLE_VM_E2E:?set HOMEKHELPER_BACKUP_REMOVABLE_VM_E2E=1}"
[[ $HOMEKHELPER_BACKUP_REMOVABLE_VM_E2E == 1 ]] || exit 2
: "${HOMEKHELPER_VM_ROOT:?set HOMEKHELPER_VM_ROOT}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set HOMEKHELPER_VM_ADMIN_PASSWORD}"
vm_root="$HOMEKHELPER_VM_ROOT"
ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
password_b64=$(printf %s "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')
run_id="${HOMEKHELPER_BACKUP_REMOVABLE_VM_E2E_RUN_ID:-$$}"
diagnostics_only="${HOMEKHELPER_BACKUP_REMOVABLE_VM_DIAGNOSTICS_ONLY:-0}"
[[ $diagnostics_only == 0 || $diagnostics_only == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_BACKUP_REMOVABLE_VM_DIAGNOSTICS_ONLY must be 0 or 1' >&2
  exit 2
}
vm_root_real=$(realpath --canonicalize-existing -- "$vm_root")
case "$vm_root_real" in
  /tmp/homekhelper-removable-e2e-*/debian13|/var/tmp/homekhelper-removable-e2e-*/debian13) ;;
  *)
    printf 'Refusing removable-device E2E outside a dedicated /tmp guest root: %s\n' \
      "$vm_root_real" >&2
    exit 1
    ;;
esac
guest_disk="$vm_root_real/removable-test.qcow2"
[[ -f $guest_disk && ! -L $guest_disk ]] || {
  printf 'Disposable USB QCOW2 is missing or not a regular file: %s\n' "$guest_disk" >&2
  exit 1
}
qemu_pid_file="$vm_root_real/qemu.pid"
[[ -f $qemu_pid_file ]] || { printf '%s\n' 'Disposable VM QEMU pid file is missing.' >&2; exit 1; }
qemu_pid=$(<"$qemu_pid_file")
[[ $qemu_pid =~ ^[1-9][0-9]*$ && -r /proc/$qemu_pid/cmdline ]] || {
  printf '%s\n' 'Disposable VM QEMU process is not running.' >&2
  exit 1
}
qemu_args=$(tr '\0' ' ' <"/proc/$qemu_pid/cmdline")
[[ $qemu_args == *"$vm_root_real/homekhelper-debian13.qcow2"* && \
   $qemu_args == *"$guest_disk"* && $qemu_args == *'usb-storage'* && \
   $qemu_args == *"$vm_root_real/qmp.sock"* && \
   $qemu_args == *'homekhelper-removable-device'* ]] || {
  printf '%s\n' 'QEMU command line does not attach only the expected disposable guest and USB QCOW2.' >&2
  exit 1
}
[[ -S $vm_root_real/qmp.sock && ! -L $vm_root_real/qmp.sock ]] || {
  printf '%s\n' 'Disposable removable-device QMP socket is missing or unsafe.' >&2
  exit 1
}
active_qemu_count=$(python3 - <<'PY'
from pathlib import Path

count = 0
for entry in Path('/proc').iterdir():
    if not entry.name.isdigit():
        continue
    try:
        argv = (entry / 'cmdline').read_bytes().split(b'\0')
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        continue
    if argv and Path(argv[0].decode(errors='replace')).name == 'qemu-system-x86_64':
        count += 1
print(count)
PY
)
[[ $active_qemu_count == 1 ]] || {
  printf 'Refusing to run with %s QEMU guests active; expected only this disposable guest.\n' \
    "$active_qemu_count" >&2
  exit 1
}
# QEMU already has the disposable image open.  `--force-share` opens it in the documented
# shared read-only mode so metadata validation does not compete for its exclusive writer lock.
python3 - "$guest_disk" <<'PY'
import json,subprocess,sys
image=json.loads(subprocess.check_output(
    ['qemu-img','info','--force-share','--output=json',sys.argv[1]],text=True))
assert image.get('format') == 'qcow2' and image.get('virtual-size') == 1024**3, image
assert not image.get('backing-filename'), image
PY
qcow_filesystem_available_kib=$(df -Pk "$vm_root_real" | awk 'NR == 2 {print $4}')
[[ $qcow_filesystem_available_kib =~ ^[0-9]+$ ]] \
  && (( qcow_filesystem_available_kib >= 2 * 1024 * 1024 )) || {
  printf 'Removable backup test needs 2 GiB free on the QCOW filesystem; found %s KiB at %s.\n' \
    "${qcow_filesystem_available_kib:-unknown}" "$vm_root_real" >&2
  exit 1
}
ssh_log=$(mktemp)
trap 'rm -f -- "$ssh_log"' EXIT

guest_ssh() {
  ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
    -p "$ssh_port" root@127.0.0.1 "$@"
}

guest_scp() {
  scp -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
    -P "$ssh_port" "$@"
}

wait_for_guest_qmp_request() {
  local action=$1 request="HOMEKHELPER_QMP_REQUEST=$1:$run_id" attempt
  for attempt in $(seq 1 300); do
    if grep --fixed-strings --quiet -- "$request" "$ssh_log"; then
      qmp_execute "$action-removable"
      guest_ssh "touch '/run/homekhelper-removable-qmp-$run_id-$action.done'"
      return 0
    fi
    if ! kill -0 "$remote_ssh_pid" 2>/dev/null; then
      wait "$remote_ssh_pid" || true
      printf 'Guest stopped before requesting QMP %s.\n' "$action" >&2
      tail -c 8192 -- "$ssh_log" >&2
      return 1
    fi
    sleep 0.1
  done
  printf 'Timed out waiting for guest QMP request: %s\n' "$action" >&2
  return 1
}

qmp_execute() {
  python3 - "$vm_root_real/qmp.sock" "$guest_disk" "$1" <<'PY'
import json
import socket
import sys

path, disk_image, command = sys.argv[1:]
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    client.settimeout(5)
    client.connect(path)
    stream = client.makefile("rwb", buffering=0)
    greeting = json.loads(stream.readline())
    if "QMP" not in greeting:
        raise SystemExit("QMP greeting was missing")

    def execute(name, command_arguments=None):
        request_id = f"homekhelper-{name}"
        request = {"execute": name, "id": request_id}
        if command_arguments is not None:
            request["arguments"] = command_arguments
        stream.write(json.dumps(request, separators=(",", ":")).encode() + b"\r\n")
        while True:
            response = json.loads(stream.readline())
            if response.get("id") != request_id:
                continue
            if "error" in response:
                raise SystemExit(f"QMP {name} failed: {response['error']}")
            return response.get("return")

    execute("qmp_capabilities")
    if command == "detach-removable":
        execute("device_del", {"id": "homekhelper-removable-device"})
    elif command == "reattach-removable":
        existing_nodes = {
            node.get("node-name") for node in execute("query-named-block-nodes")
        }
        if "homekhelper-removable-file" not in existing_nodes:
            execute(
                "blockdev-add",
                {
                    "driver": "file",
                    "node-name": "homekhelper-removable-file",
                    "filename": disk_image,
                },
            )
        if "homekhelper-removable-test" not in existing_nodes:
            execute(
                "blockdev-add",
                {
                    "driver": "qcow2",
                    "node-name": "homekhelper-removable-test",
                    "file": "homekhelper-removable-file",
                },
            )
        execute(
            "device_add",
            {
                "driver": "usb-storage",
                "id": "homekhelper-removable-device",
                "drive": "homekhelper-removable-test",
                "bus": "homekhelper-removable-usb.0",
                "removable": True,
            },
        )
    else:
        raise SystemExit("unsupported test QMP action")
PY
}

# Debian's generic cloud kernel deliberately omits the USB host/storage modules needed by the
# removable-media integration test. Install Debian's regular kernel package inside this guest,
# reboot it, and verify both HomeKhelper and the USB modules before inspecting any block device.
kernel_before=$(guest_ssh 'uname -r' 2>>"$ssh_log") || {
  printf '%s\n' 'Could not read the disposable guest kernel version.' >&2
  tail -c 4096 -- "$ssh_log" >&2
  exit 1
}
if guest_ssh 'modinfo xhci_pci >/dev/null 2>&1 && modinfo usb_storage >/dev/null 2>&1' \
  >>"$ssh_log" 2>&1; then
  printf 'USB kernel modules already available in guest kernel %s.\n' "$kernel_before" >>"$ssh_log"
else
  printf 'Installing Debian linux-image-amd64 inside guest kernel %s.\n' "$kernel_before" >>"$ssh_log"
  if ! guest_ssh 'set -Eeuo pipefail
    for source in /etc/apt/sources.list /etc/apt/sources.list.d/*.sources; do
      [[ -f $source && ! -L $source ]] || continue
      sed -i -e "s|http://deb.debian.org/|https://deb.debian.org/|g" \
        -e "s|http://security.debian.org/|https://security.debian.org/|g" "$source"
    done
    if grep --recursive --extended-regexp --quiet \
      "(^[[:space:]]*deb[[:space:]]+http://|^[[:space:]]*URIs:[[:space:]]+http://)" \
      /etc/apt/sources.list /etc/apt/sources.list.d; then
      printf "%s\\n" "Refusing non-HTTPS package sources in the disposable guest." >&2
      exit 1
    fi
    export DEBIAN_FRONTEND=noninteractive
    apt-get -o DPkg::Lock::Timeout=300 update --quiet
    apt-get -o DPkg::Lock::Timeout=300 install --yes --quiet linux-image-amd64' \
    >>"$ssh_log" 2>&1; then
    printf '%s\n' 'Could not install linux-image-amd64 in the disposable guest.' >&2
    tail -c 8192 -- "$ssh_log" >&2
    exit 1
  fi
  kernel_target=$(guest_ssh 'find /lib/modules -mindepth 1 -maxdepth 1 -type d -printf "%f\n" | grep -E "^[0-9].*\+deb13-amd64$" | grep --invert-match -- "cloud" | sort --version-sort | tail -n 1' \
    2>>"$ssh_log") || kernel_target=''
  [[ $kernel_target =~ ^[0-9][A-Za-z0-9.+_-]*\+deb13-amd64$ ]] || {
    printf 'No standard Debian kernel module tree was installed (found: %s).\n' \
      "${kernel_target:-none}" >&2
    tail -c 8192 -- "$ssh_log" >&2
    exit 1
  }
  if ! guest_ssh bash -s -- "$kernel_target" >>"$ssh_log" 2>&1 <<'REMOTE_KERNEL'
set -Eeuo pipefail
kernel_target=$1
modinfo -k "$kernel_target" xhci_pci >/dev/null
modinfo -k "$kernel_target" usb_storage >/dev/null
entry_id=$(python3 - "$kernel_target" <<'PY'
import pathlib,re,sys
target=sys.argv[1]
config=pathlib.Path('/boot/grub/grub.cfg').read_text(encoding='utf-8')
lines=config.splitlines()
start_re=re.compile(r"^\s*(submenu|menuentry)\s+(['\"])(.*?)\2(.*)\{\s*$")
id_re=re.compile(r"(?:--id(?:=|\s+)|\$menuentry_id_option\s+)(['\"])(.*?)\1")
depth=0
submenus=[]
current_entry=None
for line in lines:
    start=start_re.match(line)
    if start:
        kind, title, attributes=start.group(1),start.group(3),start.group(4)
        match_id=id_re.search(attributes)
        token=match_id.group(2) if match_id else title
        depth+=1
        if kind=='submenu':
            submenus.append((token,depth))
        else:
            current_entry=(token,tuple(item[0] for item in submenus),depth)
        continue
    if current_entry and re.search(r"\blinux(?:efi)?\s+\S*vmlinuz-"+re.escape(target)+r"(?:\s|$)",line):
        token,parent_path,_=current_entry
        print('>'.join((*parent_path,token)))
        break
    if re.match(r"^\s*}\s*$",line):
        if current_entry and current_entry[2]==depth:
            current_entry=None
        if submenus and submenus[-1][1]==depth:
            submenus.pop()
        depth=max(0,depth-1)
else:
    matches=[line.strip() for line in lines if 'menuentry ' in line or 'submenu ' in line or 'vmlinuz-' in line]
    print('GRUB menu entries and kernel paths:\n'+'\n'.join(matches[:120]),file=sys.stderr)
    raise SystemExit(f'GRUB entry for exact vmlinuz-{target} not found')
PY
)
[[ -n $entry_id ]]
grub-reboot "$entry_id"
printf 'Standard kernel module tree verified: %s\n' "$kernel_target"
printf 'One-shot GRUB entry selected: %s\n' "$entry_id"
grub-editenv list
REMOTE_KERNEL
  then
    printf '%s\n' 'Could not verify USB modules and select the standard Debian kernel in GRUB.' >&2
    tail -c 8192 -- "$ssh_log" >&2
    exit 1
  fi
  guest_ssh 'sync; systemctl reboot' >>"$ssh_log" 2>&1 || true
  kernel_after=''
  health_ready=false
  for attempt in $(seq 1 120); do
    if kernel_after=$(guest_ssh 'uname -r' 2>>"$ssh_log") && [[ $kernel_after == "$kernel_target" ]] && \
      guest_ssh 'systemctl is-active --quiet homekhelperd.service && curl --fail --silent --show-error --max-time 3 http://127.0.0.1:9080/api/v1/health >/dev/null' \
        >>"$ssh_log" 2>&1; then
      health_ready=true
      break
    fi
    sleep 2
  done
  [[ $health_ready == true ]] || {
    printf 'Guest did not reboot into standard kernel %s with HomeKhelper healthy (before=%s after=%s).\n' \
      "$kernel_target" "$kernel_before" "${kernel_after:-unavailable}" >&2
    tail -c 8192 -- "$ssh_log" >&2
    exit 1
  }
  printf 'Guest rebooted from %s to standard kernel %s; HomeKhelper health is OK.\n' \
    "$kernel_before" "$kernel_target" >>"$ssh_log"
fi
if ! guest_ssh 'modinfo xhci_pci >/dev/null && modinfo usb_storage >/dev/null && modprobe xhci_pci && modprobe usb_storage && udevadm settle && systemctl is-active --quiet homekhelperd.service && curl --fail --silent --show-error --max-time 3 http://127.0.0.1:9080/api/v1/health >/dev/null' \
  >>"$ssh_log" 2>&1; then
  printf '%s\n' 'USB kernel module metadata/load or post-reboot HomeKhelper health check failed.' >&2
  tail -c 8192 -- "$ssh_log" >&2
  exit 1
fi
printf '%s\n' 'xhci_pci and usb_storage metadata/load plus HomeKhelper health verified.' >>"$ssh_log"

mount_parser_source="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/backup_removable_mount_parser.py"
[[ -f $mount_parser_source && ! -L $mount_parser_source ]]
guest_scp "$mount_parser_source" root@127.0.0.1:/tmp/homekhelper-removable-mount-parser.py

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" -p "$ssh_port" root@127.0.0.1 \
  "PASSWORD_B64=$(printf %q "$password_b64") RUN_ID=$(printf %q "$run_id") DIAGNOSTICS_ONLY=$(printf %q "$diagnostics_only") bash -s" >>"$ssh_log" 2>&1 <<'REMOTE' &
set -Eeuo pipefail
password=$(printf %s "$PASSWORD_B64" | base64 --decode)
storage_root=/mnt/homekhelper/storage
mount_id=removable-e2e-$RUN_ID
mount_path=$storage_root/$mount_id
plan=removable-e2e-$RUN_ID
files=/var/lib/homekhelper/files
source=removable-e2e-source-$RUN_ID
restored=removable-e2e-restored-$RUN_ID
account=integration-admin
mount_parser=/tmp/homekhelper-removable-mount-parser.py
jar=''
csrf=''
response=''
response_status=''
response_status_file=''
device=''
mounted=false
request_qmp() {
  local action=$1 marker="/run/homekhelper-removable-qmp-$RUN_ID-$1.done"
  printf 'HOMEKHELPER_QMP_REQUEST=%s:%s\n' "$action" "$RUN_ID" >&2
  for attempt in $(seq 1 300); do
    if [[ -e $marker ]]; then
      rm -f -- "$marker"
      return 0
    fi
    sleep 0.1
  done
  printf 'Timed out waiting for host QMP action: %s\n' "$action" >&2
  return 1
}
cleanup() {
  if [[ -n $csrf ]]; then
    curl -q --silent --output /dev/null --cookie "$jar" --header "x-csrf-token: $csrf" \
      --header content-type:application/json --data "{\"id\":\"$plan\"}" \
      http://127.0.0.1:9080/api/v1/plugins/backup.removable/operations/remove || true
  fi
  [[ $mounted == true ]] && nsenter -t 1 -m -- umount "$mount_path" || true
  nsenter -t 1 -m -- rmdir -- "$mount_path" 2>/dev/null || true
  rm -f -- "$mount_parser"
  rm -f -- "/run/homekhelper-removable-qmp-$RUN_ID-detach.done" \
    "/run/homekhelper-removable-qmp-$RUN_ID-reattach.done"
  rm -rf -- "$files/$source" "$files/$restored"
  [[ -n $jar ]] && rm -f -- "$jar"
  [[ -n $response ]] && rm -f -- "$response"
  [[ -n $response_status_file ]] && rm -f -- "$response_status_file"
  return 0
}
on_error() {
  run_status=$3
  printf 'Removable backup E2E failed at guest line %s (exit %s), command: %.500s\n' \
    "$1" "$run_status" "$2" >&2
  if [[ -n $response_status_file && -s $response_status_file ]]; then
    response_status=$(<"$response_status_file")
  fi
  if [[ -n $response && -s $response ]]; then
    printf 'Last HTTP status: %s; redacted error: ' "${response_status:-unknown}" >&2
    python3 - "$response" "$password" "$csrf" <<'PY' >&2
import json,re,sys
try:
    payload=json.load(open(sys.argv[1],encoding='utf-8'))
except (OSError,UnicodeError,json.JSONDecodeError):
    print('{"error":"response body was not valid JSON"}')
else:
    message=payload.get('error') if isinstance(payload,dict) else None
    if not isinstance(message,str):
        message='response did not contain a safe error field'
    for secret in sys.argv[2:]:
        if secret:
            message=message.replace(secret,'[REDACTED]')
    message=re.sub(r'(?i)(password|token|secret)(\s*[:=]\s*)[^\s,;]+',r'\1\2[REDACTED]',message)
    print(json.dumps({'error':message[:1024]},ensure_ascii=True))
PY
  fi
  exit "$run_status"
}
trap 'on_error "$LINENO" "$BASH_COMMAND" "$?"' ERR
trap cleanup EXIT

# The device is chosen only from the USB-backed removable block devices inside this guest. The
# provisioner attaches a separate sparse QCOW2 as USB mass storage; vda is never a candidate.
declare -a candidates=()
for sys_device in /sys/block/*; do
  [[ -r $sys_device/removable && $(<"$sys_device/removable") == 1 ]] || continue
  bytes=$(($(<"$sys_device/size") * 512))
  (( bytes >= 900 * 1024 * 1024 && bytes <= 1100 * 1024 * 1024 )) || continue
  block_device="/dev/${sys_device##*/}"
  [[ $(lsblk --noheadings --nodeps --output TYPE "$block_device" | xargs) == disk ]] || continue
  [[ $(lsblk --noheadings --nodeps --output TRAN "$block_device" | xargs) == usb ]] || continue
  candidates+=("$block_device")
done
dump_removable_device_diagnostics() {
  printf '%s\n' 'Guest block devices (name, removable, sectors, size):' >&2
  for sys_device in /sys/block/*; do
    [[ -d $sys_device ]] || continue
    name=${sys_device##*/}
    removable=unavailable
    sectors=unavailable
    [[ ! -r $sys_device/removable ]] || removable=$(<"$sys_device/removable")
    [[ ! -r $sys_device/size ]] || sectors=$(<"$sys_device/size")
    printf '  %s removable=%s sectors=%s\n' "$name" "$removable" "$sectors" >&2
  done
  printf '%s\n' 'lsblk inventory:' >&2
  lsblk --bytes --all --output NAME,MAJ:MIN,RM,SIZE,RO,TYPE,TRAN,MODEL,PATH,MOUNTPOINTS \
    2>&1 | head -c 4096 >&2 || true
  printf '\n%s\n' 'Recent USB, xHCI, SCSI, UAS and block-device kernel messages:' >&2
  dmesg --ctime 2>&1 | grep --ignore-case --extended-regexp \
    'usb|xhci|scsi|uas|sd[a-z]' | tail -n 60 | cut -c1-400 | head -c 8192 >&2 || true
  printf '\n%s\n' 'USB sysfs devices:' >&2
  for usb_device in /sys/bus/usb/devices/*; do
    [[ -d $usb_device ]] || continue
    product=unknown
    vendor=unknown
    [[ ! -r $usb_device/product ]] || product=$(<"$usb_device/product")
    [[ ! -r $usb_device/idVendor ]] || vendor=$(<"$usb_device/idVendor")
    printf '  %s vendor=%s product=%s\n' "${usb_device##*/}" "$vendor" "$product" >&2
  done | head -c 2048 >&2
}
if [[ $DIAGNOSTICS_ONLY == 1 ]]; then
  printf 'Before module load: discovered %s removable 1 GiB candidate(s). No filesystem will be formatted.\n' \
    "${#candidates[@]}" >&2
  printf '%s\n' 'Loaded kernel modules before probing:' >&2
  lsmod 2>&1 | head -c 4096 >&2 || true
  for module in xhci_pci usb_storage; do
    printf 'Module metadata for %s:\n' "$module" >&2
    if command -v modinfo >/dev/null; then
      modinfo "$module" 2>&1 | head -c 2048 >&2 || true
    else
      printf '%s\n' 'modinfo is unavailable' >&2
    fi
  done
  if command -v lspci >/dev/null; then
    printf '%s\n' 'PCI devices and bound drivers:' >&2
    lspci -nnk 2>&1 | grep --before-context=1 --after-context=3 \
      --extended-regexp '1b36:000d|USB controller|xhci' | head -c 4096 >&2 || true
  else
    printf '%s\n' 'lspci is unavailable (pciutils is not installed)' >&2
  fi
  for module in xhci_pci usb_storage; do
    if modprobe "$module" 2>&1; then
      printf 'modprobe %s: loaded or already loaded\n' "$module" >&2
    else
      printf 'modprobe %s: unavailable or failed\n' "$module" >&2
    fi
  done
  sleep 1
  printf '%s\n' 'USB driver bindings after module load:' >&2
  for driver_path in /sys/bus/pci/drivers/xhci_hcd /sys/bus/usb/drivers/usb-storage; do
    if [[ -d $driver_path ]]; then
      printf '  %s\n' "$driver_path" >&2
      find "$driver_path" -maxdepth 1 -mindepth 1 -type l -printf '    %f\n' 2>&1 | head -c 2048 >&2 || true
    else
      printf '  missing: %s\n' "$driver_path" >&2
    fi
  done
  candidates=()
  for sys_device in /sys/block/*; do
    [[ -r $sys_device/removable && $(<"$sys_device/removable") == 1 ]] || continue
    bytes=$(($(<"$sys_device/size") * 512))
    (( bytes >= 900 * 1024 * 1024 && bytes <= 1100 * 1024 * 1024 )) || continue
    block_device="/dev/${sys_device##*/}"
    [[ $(lsblk --noheadings --nodeps --output TYPE "$block_device" | xargs) == disk ]] || continue
    [[ $(lsblk --noheadings --nodeps --output TRAN "$block_device" | xargs) == usb ]] || continue
    candidates+=("$block_device")
  done
  printf 'After module load: discovered %s removable 1 GiB candidate(s); no filesystem was formatted.\n' \
    "${#candidates[@]}" >&2
  dump_removable_device_diagnostics
  (( ${#candidates[@]} == 1 )) || {
    printf '%s\n' 'Diagnostic gate failed: expected exactly the USB test QCOW2 as an RM=1 disk.' >&2
    exit 1
  }
  device=${candidates[0]}
  [[ $device != /dev/vda && $(<"/sys/block/${device##*/}/removable") == 1 && \
    $(lsblk --noheadings --nodeps --output TYPE "$device" | xargs) == disk && \
    $(lsblk --noheadings --nodeps --output TRAN "$device" | xargs) == usb ]] || {
    printf 'Diagnostic gate rejected device identity: %s\n' "$device" >&2
    exit 1
  }
  if lsblk --noheadings --list --output MOUNTPOINTS "$device" | grep --quiet -- '[^[:space:]]'; then
    printf 'Diagnostic gate rejected mounted USB device: %s\n' "$device" >&2
    exit 1
  fi
  printf 'Diagnostic gate passed for %s: RM=1, TYPE=disk, TRAN=usb, size within 900-1100 MiB; no format performed.\n' \
    "$device" >&2
  exit 0
fi
(( ${#candidates[@]} == 1 )) || {
  printf 'Expected one 1 GiB removable test disk in the guest; found %s.\n' \
    "${#candidates[@]}" >&2
  dump_removable_device_diagnostics
  exit 1
}
device=${candidates[0]}
[[ $device != /dev/vda && $(<"/sys/block/${device##*/}/removable") == 1 ]]
[[ $(lsblk --noheadings --nodeps --output TYPE "$device" | xargs) == disk && \
  $(lsblk --noheadings --nodeps --output TRAN "$device" | xargs) == usb ]]
if lsblk --noheadings --list --output MOUNTPOINTS "$device" | grep --quiet -- '[^[:space:]]'; then
  printf 'Refusing to format already-mounted guest test device %s.\n' "$device" >&2
  exit 1
fi
daemon_pid=$(systemctl show --property MainPID --value homekhelperd.service)
[[ $daemon_pid =~ ^[1-9][0-9]*$ ]]
command -v nsenter >/dev/null
host_storage_mount=$(nsenter -t 1 -m -- findmnt --noheadings \
  --output TARGET,SOURCE,PROPAGATION --target "$storage_root")
host_storage_target=$(awk '{print $1}' <<<"$host_storage_mount")
daemon_storage_mountinfo=$(awk -v target="$host_storage_target" \
  '$5 == target { print; found = 1 } END { if (!found) exit 1 }' "/proc/$daemon_pid/mountinfo") \
  || daemon_storage_mountinfo='no matching parent mount entry'
host_storage_mountinfo=$(awk -v target="$host_storage_target" \
  '$5 == target { print; found = 1 } END { if (!found) exit 1 }' /proc/1/mountinfo) \
  || host_storage_mountinfo='no matching parent mount entry'
daemon_storage_path="/proc/$daemon_pid/root$storage_root"
printf 'Pre-mount PID1 findmnt (target/source/propagation): %s\n' "$host_storage_mount" >&2
printf 'Pre-mount PID1 mountinfo parent: %s\n' "$host_storage_mountinfo" >&2
printf 'Pre-mount daemon mountinfo parent: %s\n' "$daemon_storage_mountinfo" >&2
host_shared_group=$(awk -v target="$host_storage_target" \
  '$5 == target { for (i = 7; i <= NF && $i != "-"; i++) if ($i ~ /^shared:/) { sub(/^shared:/, "", $i); print $i; exit } }' \
  /proc/1/mountinfo)
daemon_master_group=$(awk -v target="$host_storage_target" \
  '$5 == target { for (i = 7; i <= NF && $i != "-"; i++) if ($i ~ /^master:/) { sub(/^master:/, "", $i); print $i; exit } }' \
  "/proc/$daemon_pid/mountinfo")
[[ -n $host_shared_group && $daemon_master_group == "$host_shared_group" ]] || {
  printf 'Storage propagation is not host-shared → daemon-slave (host shared=%s, daemon master=%s).\n' \
    "${host_shared_group:-missing}" "${daemon_master_group:-missing}" >&2
  exit 1
}
printf 'Pre-mount daemon storage-root permissions: ' >&2
stat --format='%a %U:%G' -- "$daemon_storage_path" >&2
preexisting_daemon_mountinfo=$(awk -v target="$mount_path" \
  '$5 == target { print; found = 1 } END { if (!found) exit 1 }' "/proc/$daemon_pid/mountinfo") \
  || preexisting_daemon_mountinfo='no matching child mount entry before mount'
printf 'Pre-mount daemon mountinfo child: %s\n' "$preexisting_daemon_mountinfo" >&2
command -v mkfs.ext4 >/dev/null
mkfs.ext4 -F -L "HKREM$RUN_ID" "$device" >/dev/null
uuid=$(blkid --output value --match-tag UUID "$device")
[[ -n $uuid ]]
storage_root_permissions=$(stat --format='%a %U:%G' -- "$storage_root")
[[ $storage_root_permissions == '750 root:homekhelper' ]] || {
  printf 'Unexpected installed storage-root permissions: %s\n' "$storage_root_permissions" >&2
  exit 1
}
install --directory --owner=root --group=homekhelper --mode=0750 "$mount_path"
mountpoint_permissions=$(stat --format='%a %U:%G' -- "$mount_path")
[[ $mountpoint_permissions == '750 root:homekhelper' ]]
nsenter -t 1 -m -- mount -t ext4 -o rw,nosuid,nodev,noexec "$device" "$mount_path"
mounted=true
host_mount_diagnostic=$(nsenter -t 1 -m -- findmnt --noheadings \
  --output TARGET,SOURCE,FSTYPE,PROPAGATION --target "$mount_path" 2>&1) || true
host_mountinfo_diagnostic=$(awk -v target="$mount_path" \
  '$5 == target { print; found = 1 } END { if (!found) print "no exact mountinfo entry" }' \
  /proc/1/mountinfo)
daemon_mountinfo_diagnostic=$(awk -v target="$mount_path" \
  '$5 == target { print; found = 1 } END { if (!found) print "no exact mountinfo entry" }' \
  "/proc/$daemon_pid/mountinfo")
printf 'Post-mount PID1 findmnt (target/source/fstype/propagation): %s\n' \
  "${host_mount_diagnostic:-no findmnt result}" >&2
printf 'Post-mount PID1 mountinfo at/below target: %s\n' \
  "$host_mountinfo_diagnostic" >&2
printf 'Post-mount daemon mountinfo at/below target: %s\n' \
  "$daemon_mountinfo_diagnostic" >&2
propagation_id=$(python3 "$mount_parser" "$mount_path" "$host_mount_diagnostic" \
  "$host_mountinfo_diagnostic" "$daemon_mountinfo_diagnostic")
printf 'PID1 and daemon mount records agree: ext4 shared:%s → master:%s.\n' \
  "$propagation_id" "$propagation_id" >&2
nsenter -t 1 -m -- test -d "$mount_path"
printf 'PID1 namespace sees the exact ext4 guest mount: %s\n' "$host_mount_diagnostic" >&2
[[ $(findmnt --noheadings --output TARGET,FSTYPE --target "$mount_path" \
  | awk -v target="$mount_path" '$1 == target && $2 == "ext4" { print $2; found = 1; exit } END { if (!found) exit 1 }') == ext4 ]]
[[ $(<"/sys/block/${device##*/}/removable") == 1 ]]
daemon_root_path="/proc/$daemon_pid/root$mount_path"
if [[ -d $daemon_root_path ]]; then
  printf 'Daemon root sees mountpoint: '
  stat --format='type=%F mode=%a uid=%u gid=%g' -- "$daemon_root_path"
else
  printf 'Daemon root cannot resolve mountpoint path: %s\n' "$mount_path" >&2
fi
daemon_mountinfo=$(awk -v target="$mount_path" '$5 == target { print; found = 1 } END { if (!found) exit 1 }' \
  "/proc/$daemon_pid/mountinfo") || daemon_mountinfo='no exact mountpoint entry in daemon mountinfo'
printf 'Daemon mount namespace: %s\n' "$(readlink "/proc/$daemon_pid/ns/mnt")"
printf 'Daemon mountinfo for target: %s\n' "$daemon_mountinfo"
daemon_mount_fstype=ext4
printf 'Daemon namespace sees propagated host mount: %s at %s\n' "$daemon_mount_fstype" "$mount_path"
if nsenter -t "$daemon_pid" -m -- runuser -u homekhelper -- test -d "$mount_path"; then
  printf '%s\n' 'Daemon credentials can traverse the mountpoint.'
else
  printf '%s\n' 'Daemon credentials cannot traverse the mountpoint.' >&2
fi
# A blank ext4 root starts root-owned; provision the disposable media's managed backup folder
# for the unprivileged daemon, matching the provider's documented writable-mount requirement.
install --directory --owner=homekhelper --group=homekhelper --mode=0750 "$mount_path/homekhelper"
install --directory --owner=homekhelper --group=homekhelper --mode=0700 "$files/$source"
printf '%s\n' 'removable provider runtime payload' > "$files/$source/payload.txt"
chown homekhelper:homekhelper "$files/$source/payload.txt"

for attempt in 1 2 3 4 5; do
  curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
  [[ $attempt != 5 ]] || { printf '%s\n' 'daemon not ready' >&2; exit 1; }
  sleep 1
done
jar=$(mktemp)
response=$(mktemp)
response_status_file=$(mktemp)
bootstrap=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header content-type:application/json \
  --data "$(python3 - "$password" <<'PY'
import json,sys
print(json.dumps({'username':'integration-admin','display_name':'Integration Administrator','password':sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/bootstrap)
test "$bootstrap" = 201 || test "$bootstrap" = 400
login=$(curl --fail --silent --cookie-jar "$jar" --header content-type:application/json \
  --data "$(python3 - "$password" <<'PY'
import json,sys
print(json.dumps({'username':'integration-admin','password':sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf %s "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
post() {
  response_status=$(curl --silent --show-error --output "$response" --write-out '%{http_code}' \
    --cookie "$jar" --header "x-csrf-token: $csrf" \
    --header content-type:application/json --data "$2" \
    "http://127.0.0.1:9080/api/v1/plugins/backup.removable/operations/$1") || return
  printf '%s' "$response_status" > "$response_status_file"
  if [[ $response_status != 2?? ]]; then
    python3 - "$response" "$password" "$csrf" "$response_status" <<'PY' >&2
import json,re,sys
try:
    payload=json.load(open(sys.argv[1],encoding='utf-8'))
except (OSError,UnicodeError,json.JSONDecodeError):
    message='response body was not valid JSON'
else:
    message=payload.get('error') if isinstance(payload,dict) else None
    if not isinstance(message,str):
        message='response did not contain a safe error field'
for secret in sys.argv[2:4]:
    if secret:
        message=message.replace(secret,'[REDACTED]')
message=re.sub(r'(?i)(password|token|secret)(\s*[:=]\s*)[^\s,;]+',r'\1\2[REDACTED]',message)
print(f'HTTP {sys.argv[4]}: '+json.dumps({'error':message[:1024]},ensure_ascii=True))
PY
    return 1
  fi
  cat -- "$response"
}
post_status() {
  response_status=$(curl --silent --show-error --output "$response" --write-out '%{http_code}' \
    --cookie "$jar" --header "x-csrf-token: $csrf" --header content-type:application/json \
    --data "$2" "http://127.0.0.1:9080/api/v1/plugins/backup.removable/operations/$1")
  printf '%s' "$response_status" > "$response_status_file"
  printf '%s' "$response_status"
}

post upsert "$(python3 - "$plan" "$mount_id" "files/$source" <<'PY'
import json,sys
plan,mount,source=sys.argv[1:]
print(json.dumps({'id':plan,'name':'Disposable removable backup','mount_id':mount,
 'source':source,'destination':'homekhelper/backups','enabled':True,'keep_versions':1}))
PY
)" >/dev/null

# Exercise live hot-unplug/reconnect visibility after the daemon has started. The removable mount
# is created only in PID 1's namespace; the daemon must lose and regain that exact mount through
# its one-way slave propagation, while retaining the saved plan and rejecting offline operations.
daemon_mount_id_before=$(awk -v target="$mount_path" \
  '$5 == target { print $1; found = 1; exit } END { if (!found) exit 1 }' "/proc/$daemon_pid/mountinfo")
[[ $daemon_mount_id_before =~ ^[0-9]+$ ]]
nsenter -t 1 -m -- umount "$mount_path"
mounted=false
daemon_mount_removed=false
for attempt in $(seq 1 50); do
  if ! awk -v target="$mount_path" '$5 == target { found = 1 } END { exit !found }' \
    "/proc/$daemon_pid/mountinfo"; then
    daemon_mount_removed=true
    break
  fi
  sleep 0.1
done
[[ $daemon_mount_removed == true ]] || {
  printf '%s\n' 'Unmount did not propagate out of the daemon namespace.' >&2
  exit 1
}
offline_plan=$(post list '{}')
python3 -c 'import json,sys; plans=json.load(sys.stdin); plan=next((item for item in plans if item.get("id") == sys.argv[1]),None); assert plan is not None and plan.get("mount_available") is False, plan' \
  "$plan" <<<"$offline_plan"

# Simulate a real USB unplug at the QEMU device boundary, not only an unmount. The persistent
# backup job must stay visible, disappear from the available-volume list, and refuse a run while
# its exact removable block identity is absent. The backing image is the runner's private QCOW2.
request_qmp detach
device_removed=false
for attempt in $(seq 1 300); do
  if [[ ! -e "/sys/block/${device##*/}" ]]; then
    device_removed=true
    break
  fi
  sleep 0.1
done
[[ $device_removed == true ]] || {
  printf 'QEMU removed the USB device, but guest block device %s remained visible.\n' "$device" >&2
  exit 1
}
offline_mounts=$(post available_mounts '{}')
python3 -c 'import json,sys; mounts=json.load(sys.stdin); mount_id=sys.argv[1]; assert not any(item.get("id") == mount_id for item in mounts), mounts' \
  "$mount_id" <<<"$offline_mounts"
offline_run_status=$(post_status run "{\"id\":\"$plan\"}")
[[ $offline_run_status =~ ^4[0-9][0-9]$ ]] || {
  printf 'Removable backup accepted an offline run: HTTP %s.\n' "$offline_run_status" >&2
  exit 1
}
python3 - "$response" <<'PY'
import json,sys
error=json.load(open(sys.argv[1],encoding='utf-8'))['error']
assert 'not an active removable filesystem mount' in error, error
PY
test -z "$(find "$mount_path" -mindepth 1 -print -quit)" || {
  printf '%s\n' 'Offline backup wrote into the hidden underlying mountpoint.' >&2
  exit 1
}
printf 'USB unplug failed closed: available mount absent, backup run HTTP %s, no hidden writes.\n' \
  "$offline_run_status"

# Reattach the same QCOW2 at the same USB controller/port and rediscover by filesystem UUID,
# not by assuming Linux will reuse the prior /dev/sdX name.
request_qmp reattach
rediscovered_device=''
for attempt in $(seq 1 100); do
  for sys_device in /sys/block/*; do
    [[ -r $sys_device/removable && $(<"$sys_device/removable") == 1 ]] || continue
    candidate="/dev/${sys_device##*/}"
    [[ $(lsblk --noheadings --nodeps --output TYPE "$candidate" | xargs) == disk ]] || continue
    [[ $(lsblk --noheadings --nodeps --output TRAN "$candidate" | xargs) == usb ]] || continue
    [[ $(blkid --output value --match-tag UUID "$candidate" 2>/dev/null || true) == "$uuid" ]] || continue
    rediscovered_device=$candidate
    break
  done
  [[ -n $rediscovered_device ]] && break
  sleep 0.1
done
[[ $rediscovered_device == /dev/* && $rediscovered_device != /dev/vda ]] || {
  printf 'USB reattach did not rediscover the exact test filesystem UUID %s.\n' "$uuid" >&2
  exit 1
}
device=$rediscovered_device
nsenter -t 1 -m -- mount -t ext4 -o rw,nosuid,nodev,noexec "$device" "$mount_path"
mounted=true
daemon_mount_id_after=''
device_major_minor=$(lsblk --noheadings --nodeps --output MAJ:MIN "$device" | xargs)
for attempt in $(seq 1 50); do
  daemon_mount_id_after=$(awk -v target="$mount_path" \
    -v expected_device="$device_major_minor" \
    '$5 == target && $3 == expected_device && $0 ~ / - ext4 / { print $1; found = 1; exit } END { if (!found) exit 1 }' \
    "/proc/$daemon_pid/mountinfo") || daemon_mount_id_after=''
  [[ -n $daemon_mount_id_after ]] && break
  sleep 0.1
done
[[ $daemon_mount_id_after =~ ^[0-9]+$ ]] || {
  printf 'Remounted device %s (%s) did not arrive as an ext4 mount in the daemon namespace (mount ID=%s).\n' \
    "$device" "$device_major_minor" "${daemon_mount_id_after:-missing}" >&2
  exit 1
}
online_plan=$(post list '{}')
python3 -c 'import json,sys; plans=json.load(sys.stdin); plan=next((item for item in plans if item.get("id") == sys.argv[1]),None); assert plan is not None and plan.get("mount_available") is True, plan' \
  "$plan" <<<"$online_plan"
printf 'Live removable mount propagation recovered with daemon mount ID %s (previous ID %s; IDs may be reused).\n' \
  "$daemon_mount_id_after" "$daemon_mount_id_before"

first=$(post run "{\"id\":\"$plan\"}")
one=$(printf %s "$first" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
[[ $one =~ ^[0-9]{20}$ ]]
verified=$(post verify "{\"id\":\"$plan\",\"version\":\"$one\"}")
source_bytes=$(stat --format=%s "$files/$source/payload.txt")
printf %s "$verified" | python3 -c \
  'import json,sys; r=json.load(sys.stdin); assert r["files_verified"] == 1 and r["bytes_verified"] == int(sys.argv[1])' \
  "$source_bytes"
restored_result=$(post restore "$(python3 - "$plan" "$one" "files/$restored" <<'PY'
import json,sys
print(json.dumps({'id':sys.argv[1],'version':sys.argv[2],'destination':sys.argv[3],'overwrite':False}))
PY
)")
printf %s "$restored_result" | python3 -c \
  'import json,sys; r=json.load(sys.stdin); assert r["files_restored"] == 1 and r["bytes_restored"] == int(sys.argv[1]) and r["overwrite_policy"] == "never"' \
  "$source_bytes"
test "$(stat --format=%s "$files/$restored/payload.txt")" = "$source_bytes"
cmp --silent "$files/$source/payload.txt" "$files/$restored/payload.txt"
python3 - "$files/$source/payload.txt" "$files/$restored/payload.txt" <<'PY'
import hashlib,pathlib,sys
source=pathlib.Path(sys.argv[1]).read_bytes()
restored=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(source).digest() == hashlib.sha256(restored).digest()
PY
overwrite_status=$(post_status restore "$(python3 - "$plan" "$one" "files/$restored" <<'PY'
import json,sys
print(json.dumps({'id':sys.argv[1],'version':sys.argv[2],'destination':sys.argv[3],'overwrite':False}))
PY
)")
test "$overwrite_status" = 400
python3 - "$response" <<'PY'
import json,sys
error=json.load(open(sys.argv[1],encoding='utf-8'))['error']
assert 'restore destination already exists; removable restore never overwrites' in error, error
PY
test "$(cat "$files/$restored/payload.txt")" = 'removable provider runtime payload'

# Keep one version and verify retention before tampering with the surviving version.
printf '%s\n' 'removable provider second version' > "$files/$source/payload.txt"
chown homekhelper:homekhelper "$files/$source/payload.txt"
sleep 0.001
second=$(post run "{\"id\":\"$plan\"}")
two=$(printf %s "$second" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
[[ $two =~ ^[0-9]{20} && $two != "$one" ]]
printf %s "$second" | grep --quiet '"removed_versions":1'
versions=$(post list_versions "{\"id\":\"$plan\"}")
printf %s "$versions" | python3 -c 'import json,sys; assert json.load(sys.stdin)==[{"version":sys.argv[1]}]' "$two"
test ! -e "$mount_path/homekhelper/backups/$one"

payload="$mount_path/homekhelper/backups/$two/payload.txt"
runuser -u homekhelper -- python3 - "$payload" <<'PY'
import pathlib,sys
path=pathlib.Path(sys.argv[1])
original=path.read_bytes()
path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
PY
sync -f "$payload"
tampered_status=$(post_status verify "{\"id\":\"$plan\",\"version\":\"$two\"}")
test "$tampered_status" = 400
python3 - "$response" <<'PY'
import json,sys
error=json.load(open(sys.argv[1],encoding='utf-8'))['error']
assert 'removable-media backup file failed integrity verification' in error, error
PY
tampered_restore_status=$(post_status restore "$(python3 - "$plan" "$two" "files/removable-e2e-tampered-$RUN_ID" <<'PY'
import json,sys
print(json.dumps({'id':sys.argv[1],'version':sys.argv[2],'destination':sys.argv[3]}))
PY
)")
test "$tampered_restore_status" = 400
python3 - "$response" <<'PY'
import json,sys
error=json.load(open(sys.argv[1],encoding='utf-8'))['error']
assert 'verify removable-media backup before ACL checks' in error, error
PY
test ! -e "$files/removable-e2e-tampered-$RUN_ID"
test -z "$(find "$files" -maxdepth 1 -type d \
  -name ".removable-e2e-tampered-$RUN_ID.homekhelper-removable-restore-*.staging" \
  -print -quit)"
printf '%s\n' 'Removable backup VM integration test passed.'
REMOTE
remote_ssh_pid=$!
wait_for_guest_qmp_request detach
wait_for_guest_qmp_request reattach
if wait "$remote_ssh_pid"; then
  cat -- "$ssh_log"
else
  status=$?
  printf 'Removable backup guest SSH failed (exit %s); last 8192 bytes follow:\n' "$status" >&2
  tail -c 8192 -- "$ssh_log" >&2
  printf '\n' >&2
  exit "$status"
fi
