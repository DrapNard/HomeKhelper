#!/usr/bin/env bash
# Safe CLI/path/checksum tests for the Debian Btrfs-root VM helper. This never starts QEMU.
set -euo pipefail

readonly root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly helper="$root/tools/provision_debian13_btrfs_root_vm.sh"
readonly scratch=$(mktemp -d /var/tmp/homekhelper-btrfs-root-helper-test.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
readonly fixture_iso="$scratch/debian13-netinst.iso"
readonly vm_root="/var/tmp/homekhelper-btrfs-root-unit-$$"
printf 'unit fixture only\n' > "$fixture_iso"
readonly digest=$(sha512sum -- "$fixture_iso" | cut -d ' ' -f 1)

expect_failure() {
    if "$@" >"$scratch/stdout" 2>"$scratch/stderr"; then
        printf 'expected failure but command succeeded: %q ' "$@" >&2
        printf '\n' >&2
        exit 1
    fi
}

"$helper" --iso "$fixture_iso" --sha512 "$digest" --vm-root "$vm_root" \
    --ssh-port 2237 --preflight-only >"$scratch/preflight"
grep -Fq 'ISO SHA-512 verified' "$scratch/preflight"
test ! -e "$vm_root"

expect_failure "$helper" --iso "$fixture_iso" --sha512 "${digest%?}0" \
    --vm-root "$vm_root" --preflight-only
test ! -e "$vm_root"
expect_failure "$helper" --iso "$fixture_iso" --sha512 "${digest%?}" \
    --vm-root "$vm_root" --preflight-only
wrong_digest="0${digest:1}"
[[ ${digest:0:1} != 0 ]] || wrong_digest="1${digest:1}"
expect_failure "$helper" --iso "$fixture_iso" --sha512 "$wrong_digest" \
    --vm-root "$vm_root" --preflight-only
expect_failure "$helper" --iso "$fixture_iso" --sha512 "$digest" \
    --vm-root "$scratch/unsafe-root" --preflight-only
expect_failure "$helper" --iso "$fixture_iso" --sha512 "$digest" \
    --vm-root "$vm_root" --ssh-port 22 --preflight-only
expect_failure "$helper" --iso "$fixture_iso" --sha512 "$digest" \
    --vm-root "$vm_root" --ssh-port 65536 --preflight-only
expect_failure "$helper" --iso "$scratch/missing.iso" --sha512 "$digest" \
    --vm-root "$vm_root" --preflight-only
ln -s -- "$fixture_iso" "$scratch/iso-link"
expect_failure "$helper" --iso "$scratch/iso-link" --sha512 "$digest" \
    --vm-root "$vm_root" --preflight-only
"$helper" --iso "$fixture_iso" --sha512 "$digest" --vm-root "$vm_root" \
    --ssh-port 1024 --preflight-only >/dev/null
"$helper" --iso "$fixture_iso" --sha512 "$digest" --vm-root "$vm_root" \
    --ssh-port 65535 --preflight-only >/dev/null

mkdir -m 0700 -- "$vm_root"
printf 'preserve this fixture\n' > "$vm_root/keep.txt"
expect_failure "$helper" --iso "$fixture_iso" --sha512 "$digest" \
    --vm-root "$vm_root" --preflight-only
grep -Fxq 'preserve this fixture' "$vm_root/keep.txt"
rm -rf -- "$vm_root"
ln -s -- "$scratch" "$vm_root"
expect_failure "$helper" --iso "$fixture_iso" --sha512 "$digest" \
    --vm-root "$vm_root" --preflight-only

# Pin the isolation boundary in the QEMU invocation without launching it: only the newly-created
# QCOW2 is attached, SSH is host-forwarded to loopback, and the guest is constrained to one vCPU.
grep -Fq -- '-smp 1' "$helper"
grep -Fq -- 'hostfwd=tcp:127.0.0.1:$ssh_port-:22' "$helper"
grep -Fq -- 'file=$disk_image,format=qcow2,if=virtio,cache=none' "$helper"
! grep -Eq -- '(-drive|--drive)[^[:cntrl:]]*/dev/(sd|nvme|vd|disk)' "$helper"

python3 - "$helper" "$scratch" <<'PY'
from pathlib import Path
import os
import subprocess
import sys
import stat

helper = Path(sys.argv[1]).read_text(encoding="utf-8")
scratch = Path(sys.argv[2])
qemu_guard = helper.split("qemu_process_alive() {", 1)[1].split("\n}", 1)[0]
qemu_guard_script = "qemu_process_alive() {" + qemu_guard + "\n}"

def qemu_pid_is_alive(path: Path) -> bool:
    result = subprocess.run(
        ["bash", "-c", qemu_guard_script + '\nqemu_process_alive "$1"', "pid-test", str(path)],
        check=False,
    )
    return result.returncode == 0

live_pid = scratch / "qemu-live.pid"
live_pid.write_text(f"{os.getpid()}\n", encoding="ascii")
assert qemu_pid_is_alive(live_pid)
assert not qemu_pid_is_alive(scratch / "missing-qemu.pid")
invalid_pid = scratch / "invalid-qemu.pid"
invalid_pid.write_text("not-a-pid\n", encoding="ascii")
assert not qemu_pid_is_alive(invalid_pid)
dead_pid = scratch / "dead-qemu.pid"
dead_pid.write_text("999999999\n", encoding="ascii")
assert not qemu_pid_is_alive(dead_pid)
symlink_pid = scratch / "symlink-qemu.pid"
symlink_pid.symlink_to(live_pid)
assert not qemu_pid_is_alive(symlink_pid)
assert helper.count('qemu_process_alive "$qemu_pid_file" \\') >= 2
preseed_body = helper.split('python3 - "$preseed" "$public_key" "$root_hash" <<\'PY\'\n', 1)[1].split("\nPY\n", 1)[0]
boot_body = helper.split('python3 - "$iso_tree" <<\'PY\'\n', 1)[1].split("\nPY\n", 1)[0]
fixture_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureKey unit@test"
fixture_hash = "$6$salt$fixturehash"
preseed_path = scratch / "generated-preseed.cfg"
sys.argv = ["preseed-test", str(preseed_path), fixture_key, fixture_hash]
exec(compile(preseed_body, "<generated preseed test>", "exec"), {})
preseed = preseed_path.read_text(encoding="ascii")
assert "filesystem{ ext4 }" in preseed and "mountpoint{ /boot }" in preseed
assert "filesystem{ btrfs }" in preseed and "mountpoint{ / }" in preseed
assert "d-i partman-basicfilesystems/no_swap boolean false" in preseed
assert fixture_key in preseed and fixture_hash in preseed

iso_tree = scratch / "iso-tree"
(iso_tree / "boot/grub").mkdir(parents=True)
(iso_tree / "isolinux").mkdir()
(iso_tree / "boot/grub/grub.cfg").write_text(
    "set default=0\nset timeout=5\n"
    "menuentry 'Graphical install' {\n linux /install.amd/vmlinuz --- quiet\n}\n"
    "menuentry 'Install' {\n linux /install.amd/vmlinuz --- quiet\n}\n",
    encoding="utf-8",
)
(iso_tree / "isolinux/txt.cfg").write_text(
    "label install\n menu label ^Install\n kernel /install.amd/vmlinuz\n"
    " append initrd=/install.amd/initrd.gz --- quiet\n",
    encoding="utf-8",
)
(iso_tree / "isolinux/isolinux.cfg").write_text(
    "default vesamenu.c32\ntimeout 0\n", encoding="utf-8"
)
for relative in ("boot/grub/grub.cfg", "isolinux/txt.cfg", "isolinux/isolinux.cfg"):
    (iso_tree / relative).chmod(0o444)
sys.argv = ["boot-config-test", str(iso_tree)]
exec(compile(boot_body, "<installer ISO boot config test>", "exec"), {})
grub = (iso_tree / "boot/grub/grub.cfg").read_text(encoding="utf-8")
assert 'set default="Install"' in grub and "set timeout=0" in grub
assert "menuentry 'Graphical install' {\n linux /install.amd/vmlinuz --- quiet" in grub
assert "DEBIAN_FRONTEND=text" in grub and "preseed/file=/cdrom/preseed.cfg" in grub
isolinux = (iso_tree / "isolinux/txt.cfg").read_text(encoding="utf-8")
assert "label install" in isolinux and "preseed/file=/cdrom/preseed.cfg" in isolinux
menu = (iso_tree / "isolinux/isolinux.cfg").read_text(encoding="utf-8")
assert "default install" in menu and "timeout 1" in menu
for relative in ("boot/grub/grub.cfg", "isolinux/txt.cfg", "isolinux/isolinux.cfg"):
    config = iso_tree / relative
    assert stat.S_IMODE(config.stat().st_mode) & stat.S_IWUSR, relative
PY

printf '%s\n' 'Debian Btrfs-root VM helper CLI, checksum, path-preservation, and QEMU-isolation tests passed.'
