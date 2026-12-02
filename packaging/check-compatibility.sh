#!/usr/bin/env bash
# Read-only host compatibility check for supported Linux deployment prerequisites.
set -Eeuo pipefail

fail() { printf 'HomeKhelper compatibility: [FAIL] %s\n' "$1" >&2; exit 1; }
pass() { printf 'HomeKhelper compatibility: [ OK ] %s\n' "$1"; }
info() { printf 'HomeKhelper compatibility: [INFO] %s\n' "$1"; }

[[ $(uname -s) == Linux ]] || fail 'Linux is required by this installation path'
distribution='Linux distribution (no /etc/os-release metadata)'
if [[ -r /etc/os-release ]]; then
    # shellcheck source=/dev/null
    source /etc/os-release
    distribution=${PRETTY_NAME:-${ID:-Linux distribution}}
fi
pass "software: $distribution; compatibility is based on host requirements, not distribution name"

case "$(uname -m)" in
    x86_64) pass 'hardware: x86_64 CPU; a matching release build is available' ;;
    aarch64|arm64) pass 'hardware: ARM64 CPU; a matching release build is available' ;;
    *) fail "hardware: unsupported CPU architecture $(uname -m); available release targets are x86_64 and ARM64" ;;
esac

command -v findmnt >/dev/null 2>&1 || fail 'software: findmnt is missing (install util-linux)'
filesystem=$(findmnt --noheadings --output FSTYPE --target /var/lib | tr -d '[:space:]') \
    || fail 'software: could not determine the filesystem backing /var/lib'
[[ $filesystem == btrfs ]] \
    || fail "software: /var/lib is on ${filesystem:-unknown}; managed HomeKhelper state requires Btrfs"
pass 'software: /var/lib is on Btrfs'

command -v systemctl >/dev/null 2>&1 || fail 'software: systemd/systemctl is required'
pass 'software: systemd is available'

openssl3=false
if command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -F 'libssl.so.3' >/dev/null; then
    openssl3=true
elif [[ -e /usr/lib/x86_64-linux-gnu/libssl.so.3 || -e /usr/lib/aarch64-linux-gnu/libssl.so.3 ]]; then
    openssl3=true
fi
[[ $openssl3 == true ]] || fail 'software: OpenSSL 3 runtime is missing (libssl.so.3 is required)'
pass 'software: OpenSSL 3 runtime is available'

if command -v nproc >/dev/null 2>&1; then
    info "hardware: $(nproc) CPU thread(s) available to the installer"
fi
if [[ -r /proc/meminfo ]]; then
    memory_kib=$(awk '/^MemTotal:/ { print $2; exit }' /proc/meminfo)
    [[ $memory_kib =~ ^[0-9]+$ ]] && info "hardware: $((memory_kib / 1024 / 1024)) GiB RAM detected"
fi
if command -v df >/dev/null 2>&1; then
    free_kib=$(df -Pk /var/lib | awk 'NR == 2 { print $4; exit }')
    [[ $free_kib =~ ^[0-9]+$ ]] && info "hardware: $((free_kib / 1024 / 1024)) GiB free on /var/lib"
fi

printf 'HomeKhelper compatibility: compatible; no disks were formatted, written, or benchmarked.\n'
