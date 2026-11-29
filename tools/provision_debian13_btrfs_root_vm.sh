#!/usr/bin/env bash
# Create a disposable Debian 13 guest with a real Btrfs / via Debian Installer preseeding.
# The source ISO is read-only input. All writable disks and generated installer media live only
# inside a new, caller-selected /var/tmp/homekhelper-btrfs-root-* directory.
set -Eeuo pipefail
umask 077

readonly script_name=${0##*/}
iso=''
iso_sha512=''
vm_root=''
ssh_port=2237
preflight_only=0

usage() {
    cat <<EOF
Usage: $script_name --iso DEBIAN13_AMD64_NETINST.iso --sha512 SHA512 --vm-root /var/tmp/homekhelper-btrfs-root-NAME [--ssh-port PORT] [--preflight-only]

The ISO and its checksum must be supplied locally. The helper never downloads media, reuses an
existing VM directory, or passes a host block device to QEMU. Guest SSH is forwarded only from
127.0.0.1. Installer package access uses QEMU user-mode NAT from the disposable guest.
EOF
}

fail() { printf '%s: %s\n' "$script_name" "$1" >&2; exit 2; }

qemu_process_alive() {
    local pid_file=${1:?QEMU PID file path is required}
    local pid
    [[ -f $pid_file && ! -L $pid_file && -s $pid_file ]] || return 1
    IFS= read -r pid < "$pid_file" || return 1
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
    kill -0 "$pid" 2>/dev/null
}

while (($#)); do
    case $1 in
    --iso)
        (($# >= 2)) || fail '--iso needs a path'
        iso=$2
        shift 2
        ;;
    --sha512)
        (($# >= 2)) || fail '--sha512 needs a digest'
        iso_sha512=${2,,}
        shift 2
        ;;
    --vm-root)
        (($# >= 2)) || fail '--vm-root needs a new directory path'
        vm_root=$2
        shift 2
        ;;
    --ssh-port)
        (($# >= 2)) || fail '--ssh-port needs a TCP port'
        ssh_port=$2
        shift 2
        ;;
    --preflight-only)
        preflight_only=1
        shift
        ;;
    -h|--help)
        usage
        exit 0
        ;;
    *) fail "unknown option: $1" ;;
    esac
done

[[ -n $iso && -n $iso_sha512 && -n $vm_root ]] || { usage >&2; exit 2; }
[[ $iso_sha512 =~ ^[[:xdigit:]]{128}$ ]] || fail 'ISO SHA-512 must contain exactly 128 hexadecimal characters'
[[ $ssh_port =~ ^[0-9]{1,5}$ ]] && ((10#$ssh_port >= 1024 && 10#$ssh_port <= 65535)) \
    || fail 'SSH port must be an unprivileged TCP port from 1024 through 65535'
[[ $vm_root == /var/tmp/homekhelper-btrfs-root-* ]] \
    || fail 'VM directory must use the reserved /var/tmp/homekhelper-btrfs-root-* prefix'
[[ ${vm_root##*/} =~ ^homekhelper-btrfs-root-[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] \
    || fail 'VM directory name contains unsafe characters'
[[ ! -e $vm_root && ! -L $vm_root ]] || fail 'VM directory already exists; existing test artifacts are never overwritten'
[[ -f $iso && ! -L $iso && -r $iso ]] || fail 'ISO must be a readable regular file, not a symlink'
iso=$(realpath -- "$iso")
actual_sha512=$(sha512sum -- "$iso" | cut -d ' ' -f 1)
[[ ${actual_sha512,,} == "$iso_sha512" ]] || fail 'supplied ISO SHA-512 does not match the ISO bytes'

if [[ $preflight_only == 1 ]]; then
    printf 'Preflight passed: ISO SHA-512 verified; fresh VM path and loopback SSH port are valid.\n'
    exit 0
fi

for command in xorriso qemu-img qemu-system-x86_64 ssh ssh-keygen ssh-keyscan taskset nice openssl python3 ss realpath; do
    command -v "$command" >/dev/null 2>&1 || fail "required host command is missing: $command"
done
ss -Hltn "sport = :$ssh_port" | grep --quiet . && fail "loopback SSH port $ssh_port is already in use"

allowed_cpus=$(awk '/^Cpus_allowed_list:/ { print $2 }' /proc/self/status)
cpu=${allowed_cpus%%[-,]*}
[[ $cpu =~ ^[0-9]+$ ]] || fail 'cannot select one allowed host CPU for QEMU'

# mkdir is atomic and is intentionally not rolled back on failure: installer ISO, QCOW2 and logs
# remain available for diagnosis, and a later run must choose a different fresh path.
mkdir -m 0700 -- "$vm_root" || fail 'could not create the fresh VM directory'
readonly disk_image="$vm_root/debian13-btrfs-root.qcow2"
readonly remastered_iso="$vm_root/debian13-btrfs-root-installer.iso"
readonly iso_tree="$vm_root/installer-iso-tree"
readonly preseed="$vm_root/preseed.cfg"
readonly serial_log="$vm_root/serial-console.log"
readonly qemu_pid_file="$vm_root/qemu.pid"
readonly ssh_key="$vm_root/id_ed25519"
readonly known_hosts="$vm_root/known_hosts"
readonly guest_user='root'

ssh-keygen -q -t ed25519 -N '' -f "$ssh_key"
public_key=$(<"$ssh_key.pub")
[[ $public_key =~ ^ssh-ed25519\ [A-Za-z0-9+/]+={0,3}(\ [A-Za-z0-9._@+-]+)?$ ]] \
    || fail 'generated SSH public key did not match the expected Ed25519 format'
root_hash=$(openssl rand -hex 32 | openssl passwd -6 -stdin)
[[ $root_hash =~ ^\$6\$[A-Za-z0-9./$]+$ ]] || fail 'could not create a SHA-512 crypt root password hash'

python3 - "$preseed" "$public_key" "$root_hash" <<'PY'
from pathlib import Path
import sys

destination, public_key, root_hash = sys.argv[1:]
if any(char in public_key for char in "'\n\r"):
    raise SystemExit("unsafe generated SSH public key")
if any(char in root_hash for char in "'\n\r"):
    raise SystemExit("unsafe generated password hash")

preseed = f'''# Generated by tools/provision_debian13_btrfs_root_vm.sh. Test VM only.
d-i debian-installer/locale string en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us
d-i netcfg/choose_interface select auto
d-i netcfg/get_hostname string homekhelper-btrfs-root
d-i netcfg/get_domain string local
d-i mirror/country string manual
d-i mirror/http/hostname string deb.debian.org
d-i mirror/http/directory string /debian
d-i mirror/http/proxy string
d-i clock-setup/utc boolean true
d-i time/zone string Etc/UTC
d-i partman-auto/method string regular
d-i partman-auto/disk string /dev/vda
d-i partman-auto/choose_recipe select homekhelper-btrfs
d-i partman-auto/expert_recipe string \\
    homekhelper-btrfs :: \\
        512 512 512 ext4 \\
            $primary{{ }} $bootable{{ }} \\
            method{{ format }} format{{ }} \\
            use_filesystem{{ }} filesystem{{ ext4 }} \\
            mountpoint{{ /boot }} \\
        . \\
        8192 8192 -1 btrfs \\
            $primary{{ }} \\
            method{{ format }} format{{ }} \\
            use_filesystem{{ }} filesystem{{ btrfs }} \\
            mountpoint{{ / }} \\
        .
d-i partman-partitioning/confirm_write_new_label boolean true
d-i partman-basicfilesystems/no_swap boolean false
d-i partman/choose_partition select finish
d-i partman/confirm boolean true
d-i partman/confirm_nooverwrite boolean true
d-i passwd/root-login boolean true
d-i passwd/root-password-crypted password {root_hash}
d-i passwd/make-user boolean false
d-i apt-setup/use_mirror boolean true
d-i pkgsel/include string openssh-server btrfs-progs acl curl ca-certificates
tasksel tasksel/first multiselect standard
d-i grub-installer/only_debian boolean true
d-i grub-installer/bootdev string /dev/vda
d-i finish-install/reboot_in_progress note
d-i preseed/late_command string in-target install -d -m 0700 /root/.ssh; in-target sh -c 'printf "%s\\n" "{public_key}" > /root/.ssh/authorized_keys'; in-target chmod 0600 /root/.ssh/authorized_keys; in-target sh -c 'printf "PermitRootLogin prohibit-password\\nPasswordAuthentication no\\n" > /etc/ssh/sshd_config.d/99-homekhelper-e2e.conf'; in-target systemctl enable ssh
'''
Path(destination).write_text(preseed, encoding="ascii")
PY
chmod 0600 -- "$preseed"

xorriso -osirrox on -indev "$iso" -extract / "$iso_tree" >/dev/null 2>&1
python3 - "$iso_tree" <<'PY'
from pathlib import Path
import stat
import sys

root = Path(sys.argv[1])
boot_args = "auto=true priority=critical DEBIAN_FRONTEND=text preseed/file=/cdrom/preseed.cfg console=ttyS0,115200n8"

def editable_regular_file(relative: str) -> Path:
    path = root / relative
    if not path.is_file() or path.is_symlink():
        raise SystemExit(f"Debian installer ISO is missing regular {relative}")
    path.chmod(path.stat().st_mode | stat.S_IWUSR)
    return path

def append_arguments(line: str) -> str:
    if "---" in line:
        before, after = line.split("---", 1)
        return f"{before.rstrip()} {boot_args} ---{after}"
    return f"{line.rstrip()} {boot_args}"

def update_grub() -> None:
    relative = "boot/grub/grub.cfg"
    path = editable_regular_file(relative)
    lines = path.read_text(encoding="utf-8").splitlines()
    selected_install = False
    changed = False
    output = []
    for line in lines:
        if line.lstrip().startswith("menuentry "):
            selected_install = "graphical" not in line.lower() and "install" in line.lower()
        if selected_install and not changed and "/install.amd/vmlinuz" in line and line.lstrip().startswith("linux"):
            line = append_arguments(line)
            changed = True
        if line.startswith("set default="):
            line = 'set default="Install"'
        if line.startswith("set timeout="):
            line = "set timeout=0"
        output.append(line)
    if not changed:
        raise SystemExit(f"could not find Debian installer boot command in {relative}")
    path.write_text("\n".join(output) + "\n", encoding="utf-8")

def update_isolinux() -> None:
    relative = "isolinux/txt.cfg"
    path = editable_regular_file(relative)
    lines = path.read_text(encoding="utf-8").splitlines()
    in_install = False
    found_install = False
    output = []
    for line in lines:
        stripped = line.strip().lower()
        if stripped.startswith("label "):
            in_install = stripped == "label install"
            found_install = found_install or in_install
        if in_install and line.lstrip().startswith("append "):
            line = append_arguments(line)
            in_install = False
        output.append(line)
    if not found_install or not any("preseed/file=/cdrom/preseed.cfg" in line for line in output):
        raise SystemExit(f"could not find the text-install boot entry in {relative}")
    path.write_text("\n".join(output) + "\n", encoding="utf-8")

def update_isolinux_menu() -> None:
    relative = "isolinux/isolinux.cfg"
    path = editable_regular_file(relative)
    lines = path.read_text(encoding="utf-8").splitlines()
    saw_default = saw_timeout = False
    output = []
    for line in lines:
        if line.lstrip().startswith("default "):
            line = "default install"
            saw_default = True
        elif line.lstrip().startswith("timeout "):
            line = "timeout 1"
            saw_timeout = True
        output.append(line)
    if not saw_default:
        output.insert(0, "default install")
    if not saw_timeout:
        output.insert(1 if saw_default else 1, "timeout 1")
    path.write_text("\n".join(output) + "\n", encoding="utf-8")

update_grub()
update_isolinux()
update_isolinux_menu()
PY
xorriso -indev "$iso" -outdev "$remastered_iso" -boot_image any replay \
    -overwrite on \
    -map "$preseed" /preseed.cfg \
    -map "$iso_tree/boot/grub/grub.cfg" /boot/grub/grub.cfg \
    -map "$iso_tree/isolinux/txt.cfg" /isolinux/txt.cfg \
    -map "$iso_tree/isolinux/isolinux.cfg" /isolinux/isolinux.cfg \
    -commit -end >/dev/null 2>&1

qemu-img create -f qcow2 -o preallocation=metadata "$disk_image" 24G >/dev/null
printf 'Starting one-vCPU Debian 13 installer; host SSH is forwarded only at 127.0.0.1:%s.\n' "$ssh_port"
nice -n 19 taskset -c "$cpu" qemu-system-x86_64 \
    -name "homekhelper-debian13-btrfs-root-${vm_root##*-}" \
    -machine pc,accel=kvm:tcg -cpu host -m 4096 -smp 1 \
    -drive "file=$disk_image,format=qcow2,if=virtio,cache=none" \
    -cdrom "$remastered_iso" -boot once=d,order=c,menu=on \
    -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$ssh_port-:22" \
    -display none -serial "file:$serial_log" -monitor none \
    -pidfile "$qemu_pid_file" -daemonize
qemu_process_alive "$qemu_pid_file" \
    || fail "QEMU exited or did not leave a live PID file; inspect $serial_log"

printf 'Waiting up to 45 minutes for Debian Installer and first boot. Installer log: %s\n' "$serial_log"
deadline=$((SECONDS + 2700))
while ((SECONDS < deadline)); do
    qemu_process_alive "$qemu_pid_file" \
        || fail "QEMU exited or its PID file disappeared before Btrfs-root SSH became ready; inspect $serial_log"
    if ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile="$known_hosts" -o GlobalKnownHostsFile=/dev/null \
        -i "$ssh_key" -p "$ssh_port" "$guest_user@127.0.0.1" \
        'test "$(findmnt -n -o FSTYPE /)" = btrfs && test "$(findmnt -n -o FSTYPE /boot)" = ext4' \
        >/dev/null 2>&1; then
        ssh-keyscan -T 5 -p "$ssh_port" 127.0.0.1 > "$known_hosts" 2>/dev/null
        chmod 0600 -- "$known_hosts"
        printf 'Debian 13 Btrfs-root VM is ready. SSH: ssh -i %q -p %s root@127.0.0.1\n' \
            "$ssh_key" "$ssh_port"
        printf 'VM artifacts: %s\n' "$vm_root"
        exit 0
    fi
    sleep 5
done
fail "timed out waiting for a verified Btrfs root; VM and installer artifacts remain at $vm_root"
