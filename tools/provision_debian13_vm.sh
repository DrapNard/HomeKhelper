#!/usr/bin/env bash
# Provision a disposable, loopback-only Debian 13 VM for HomeKhelper integration tests.
set -euo pipefail

: "${HOMEKHELPER_PROVISION_VM:?set to 1 to provision the disposable VM}"
[[ $HOMEKHELPER_PROVISION_VM == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_PROVISION_VM must be 1' >&2
    exit 2
}

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly vm_name="${HOMEKHELPER_VM_NAME:-homekhelper-debian13}"
readonly vm_hostname="${HOMEKHELPER_VM_HOSTNAME:-$vm_name}"
readonly image_mode="${HOMEKHELPER_VM_IMAGE_MODE:-offline}"
readonly allow_guest_external_network="${HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK:-0}"
readonly provided_base_image="${HOMEKHELPER_VM_BASE_IMAGE:-}"
readonly provided_base_image_sha256="${HOMEKHELPER_VM_BASE_IMAGE_SHA256:-}"
readonly image_name='debian-13-genericcloud-amd64.qcow2'
readonly image_url="https://cloud.debian.org/images/cloud/trixie/latest/${image_name}"
readonly checksums_url='https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS'
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly disk_size="${HOMEKHELPER_VM_DISK_SIZE:-12G}"
readonly btrfs_disk_size="${HOMEKHELPER_VM_BTRFS_DISK_SIZE:-}"
readonly removable_disk_size="${HOMEKHELPER_VM_REMOVABLE_DISK_SIZE:-}"
readonly enable_tpm2="${HOMEKHELPER_VM_ENABLE_TPM2:-0}"
readonly lan_mode="${HOMEKHELPER_VM_LAN_MODE:-}"
readonly lan_port="${HOMEKHELPER_VM_LAN_PORT:-}"
readonly lan_address="${HOMEKHELPER_VM_LAN_ADDRESS:-}"
readonly lan_mac="${HOMEKHELPER_VM_LAN_MAC:-}"
# A semicolon-separated set of private QEMU socket links.  Each link is
# `listen|connect,port,address/prefix,mac`.  It exists for topology tests that
# need more than two guests; every socket still binds to 127.0.0.1 and is not a
# host route or public listener.  The older single-link variables remain the
# stable interface used by existing two-VM tests.
readonly lan_links="${HOMEKHELPER_VM_LAN_LINKS:-}"
readonly ssh_key="$vm_root/id_ed25519"
readonly known_hosts="$vm_root/known_hosts"
base_image="$vm_root/$image_name"
readonly overlay_image="$vm_root/homekhelper-debian13.qcow2"
readonly btrfs_image="$vm_root/btrfs-test.qcow2"
readonly removable_image="$vm_root/removable-test.qcow2"
readonly seed_image="$vm_root/seed.iso"
readonly serial_console_log="$vm_root/serial-console.log"
readonly qemu_trace_log="$vm_root/qemu-block-trace.log"
readonly qemu_trace_events_file="$vm_root/qemu-block-trace-events"
readonly qemu_stderr_log="$vm_root/qemu-stderr.log"
readonly qmp_socket="$vm_root/qmp.sock"
readonly pid_file="$vm_root/qemu.pid"
readonly tpm_state="$vm_root/swtpm-state"
readonly tpm_socket="$vm_root/swtpm.sock"
readonly tpm_pid_file="$vm_root/swtpm.pid"

[[ $allow_guest_external_network == 0 || $allow_guest_external_network == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK must be 0 or 1' >&2
    exit 2
}
if [[ $image_mode == online && $allow_guest_external_network != 1 ]]; then
    printf '%s\n' 'Online guest provisioning requires HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=1.' >&2
    exit 2
fi
if [[ $image_mode == online ]]; then
    printf '%s\n' \
        'WARNING: the guest can contact configured Debian mirrors and other external network services.' \
        'This includes package downloads and any OCI pulls performed by later guest tests.' >&2
fi

required_commands=(prlimit qemu-img qemu-system-x86_64 ssh ssh-keygen ssh-keyscan xorriso sha256sum python3 cp cut realpath)
if [[ $image_mode == online && -z $provided_base_image ]]; then required_commands+=(curl); fi
for command in "${required_commands[@]}"; do
    command -v "$command" >/dev/null || {
        printf 'missing required command: %s\n' "$command" >&2
        exit 1
    }
done
case "$image_mode" in
    online)
        if [[ -n $provided_base_image || -n $provided_base_image_sha256 ]]; then
            [[ -n $provided_base_image && -n $provided_base_image_sha256 ]] || {
                printf '%s\n' 'a supplied Debian base image requires its SHA-256 digest' >&2
                exit 2
            }
            [[ $provided_base_image_sha256 =~ ^[[:xdigit:]]{64}$ ]] || {
                printf '%s\n' 'HOMEKHELPER_VM_BASE_IMAGE_SHA256 must be 64 hexadecimal characters' >&2
                exit 2
            }
            [[ -f $provided_base_image && ! -L $provided_base_image ]] || {
                printf '%s\n' 'supplied Debian base image must be a regular, non-symlink file' >&2
                exit 2
            }
        fi
        ;;
    offline)
        [[ -n $provided_base_image && -n $provided_base_image_sha256 ]] || {
            printf '%s\n' 'offline image mode requires HOMEKHELPER_VM_BASE_IMAGE and HOMEKHELPER_VM_BASE_IMAGE_SHA256' >&2
            exit 2
        }
        [[ $provided_base_image_sha256 =~ ^[[:xdigit:]]{64}$ ]] || {
            printf '%s\n' 'HOMEKHELPER_VM_BASE_IMAGE_SHA256 must be 64 hexadecimal characters' >&2
            exit 2
        }
        [[ -f $provided_base_image && ! -L $provided_base_image ]] || {
            printf '%s\n' 'offline Debian base image must be a regular, non-symlink file' >&2
            exit 2
        }
        ;;
    *)
        printf '%s\n' 'HOMEKHELPER_VM_IMAGE_MODE must be online or offline' >&2
        exit 2
        ;;
esac
if [[ $image_mode == offline || -n $provided_base_image ]]; then
    base_image=$(realpath --canonicalize-existing -- "$provided_base_image")
    vm_root_absolute=$(realpath --canonicalize-missing -- "$vm_root")
    [[ $base_image != "$vm_root_absolute" && $base_image != "$vm_root_absolute/"* ]] || {
        printf '%s\n' 'offline base image must remain outside the disposable VM root' >&2
        exit 2
    }
else
    base_image="$vm_root/$image_name"
fi
readonly base_image
user_network_restriction=''
if [[ $image_mode == offline ]]; then user_network_restriction=',restrict=on'; fi
[[ $disk_size =~ ^[1-9][0-9]*G$ ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_DISK_SIZE must be a whole number of GiB (for example 12G)' >&2
    exit 2
}
if [[ -n $btrfs_disk_size && ! $btrfs_disk_size =~ ^[1-9][0-9]*G$ ]]; then
    printf '%s\n' 'HOMEKHELPER_VM_BTRFS_DISK_SIZE must be a whole number of GiB (for example 4G)' >&2
    exit 2
fi
if [[ -n $removable_disk_size && ! $removable_disk_size =~ ^[1-9][0-9]*G$ ]]; then
    printf '%s\n' 'HOMEKHELPER_VM_REMOVABLE_DISK_SIZE must be a whole number of GiB (for example 1G)' >&2
    exit 2
fi
[[ $enable_tpm2 == 0 || $enable_tpm2 == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_ENABLE_TPM2 must be 0 or 1' >&2
    exit 2
}
[[ $vm_name =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_NAME contains unsupported characters' >&2
    exit 2
}
[[ $vm_hostname =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$ ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_HOSTNAME contains unsupported characters' >&2
    exit 2
}
if [[ -n $lan_links && ( -n $lan_mode || -n $lan_port || -n $lan_address || -n $lan_mac ) ]]; then
    printf '%s\n' 'use either HOMEKHELPER_VM_LAN_LINKS or the legacy single-link variables' >&2
    exit 2
fi
if [[ -n $lan_mode || -n $lan_port || -n $lan_address || -n $lan_mac ]]; then
    [[ $lan_mode == listen || $lan_mode == connect ]] || {
        printf '%s\n' 'HOMEKHELPER_VM_LAN_MODE must be listen or connect' >&2
        exit 2
    }
    [[ $lan_port =~ ^[1-9][0-9]{3,4}$ ]] && (( lan_port <= 65535 )) || {
        printf '%s\n' 'HOMEKHELPER_VM_LAN_PORT must be a TCP port between 1000 and 65535' >&2
        exit 2
    }
    [[ $lan_address =~ ^192\.168\.250\.(1|2)/24$ ]] || {
        printf '%s\n' 'HOMEKHELPER_VM_LAN_ADDRESS must be 192.168.250.1/24 or 192.168.250.2/24' >&2
        exit 2
    }
    [[ $lan_mac =~ ^52:54:00:25:00:0[12]$ ]] || {
        printf '%s\n' 'HOMEKHELPER_VM_LAN_MAC must be 52:54:00:25:00:01 or 52:54:00:25:00:02' >&2
        exit 2
    }
    if [[ $lan_mac == 52:54:00:25:00:01 && $lan_address != 192.168.250.1/24 ]] || \
        [[ $lan_mac == 52:54:00:25:00:02 && $lan_address != 192.168.250.2/24 ]]; then
        printf '%s\n' 'HOMEKHELPER_VM_LAN_MAC must match the selected private LAN address' >&2
        exit 2
    fi
fi

declare -a parsed_lan_modes=() parsed_lan_ports=() parsed_lan_addresses=() parsed_lan_macs=()
if [[ -n $lan_links ]]; then
    IFS=';' read -r -a raw_lan_links <<< "$lan_links"
    (( ${#raw_lan_links[@]} >= 1 && ${#raw_lan_links[@]} <= 3 )) || {
        printf '%s\n' 'HOMEKHELPER_VM_LAN_LINKS must contain one to three links' >&2
        exit 2
    }
    declare -A seen_lan_ports=() seen_lan_macs=()
    for raw_link in "${raw_lan_links[@]}"; do
        IFS=',' read -r mode port address mac extra <<< "$raw_link"
        [[ -n ${mode:-} && -n ${port:-} && -n ${address:-} && -n ${mac:-} && -z ${extra:-} ]] || {
            printf '%s\n' 'each HOMEKHELPER_VM_LAN_LINKS item is mode,port,192.168.25X.Y/30,52:54:00:25:XX:YY' >&2
            exit 2
        }
        [[ $mode == listen || $mode == connect ]] || { printf '%s\n' 'LAN link mode must be listen or connect' >&2; exit 2; }
        [[ $port =~ ^[1-9][0-9]{3,4}$ ]] && (( port <= 65535 )) || { printf '%s\n' 'LAN link port must be between 1000 and 65535' >&2; exit 2; }
        # Deliberately constrain test links to RFC1918 /30s reserved for the QEMU topology.
        [[ $address =~ ^192\.168\.25[1-9]\.(1|2|5|6|9|10)/30$ ]] || { printf '%s\n' 'LAN link address must be a reserved 192.168.251-259 /30 endpoint' >&2; exit 2; }
        [[ $mac =~ ^52:54:00:25:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}$ ]] || { printf '%s\n' 'LAN link MAC must be in the QEMU test range 52:54:00:25:*:*' >&2; exit 2; }
        [[ -z ${seen_lan_ports[$port]+x} && -z ${seen_lan_macs[$mac]+x} ]] || { printf '%s\n' 'LAN link ports and MACs must be unique per VM' >&2; exit 2; }
        seen_lan_ports[$port]=1
        seen_lan_macs[$mac]=1
        parsed_lan_modes+=("$mode")
        parsed_lan_ports+=("$port")
        parsed_lan_addresses+=("$address")
        parsed_lan_macs+=("$mac")
    done
fi
if [[ $enable_tpm2 == 1 ]]; then
    command -v swtpm >/dev/null || {
        printf '%s\n' 'missing required command: swtpm (required by HOMEKHELPER_VM_ENABLE_TPM2=1)' >&2
        exit 1
    }
fi

if [[ -e $vm_root ]]; then
    printf 'refusing to replace existing VM directory: %s\n' "$vm_root" >&2
    printf '%s\n' 'Remove it deliberately or set HOMEKHELPER_VM_ROOT to a new temporary directory.' >&2
    exit 1
fi

install --directory --mode 0700 "$vm_root"
cleanup() {
    status=$?
    if (( status != 0 )); then
        if [[ $enable_tpm2 == 1 && -s $tpm_pid_file ]] && kill -0 "$(<"$tpm_pid_file")" 2>/dev/null; then
            kill "$(<"$tpm_pid_file")" 2>/dev/null || true
        fi
        rm -rf -- "$vm_root"
    fi
    exit "$status"
}
trap cleanup EXIT

if [[ $image_mode == online && -z $provided_base_image ]]; then
    curl --fail --location --proto '=https' --tlsv1.2 --silent --show-error \
        --output "$base_image" "$image_url"
    curl --fail --location --proto '=https' --tlsv1.2 --silent --show-error \
        --output "$vm_root/SHA512SUMS" "$checksums_url"
    grep --fixed-strings -- " ${image_name}" "$vm_root/SHA512SUMS" > "$vm_root/image.sha512"
    [[ $(wc -l < "$vm_root/image.sha512") == 1 ]] || {
        printf '%s\n' 'Debian checksum manifest did not contain exactly one image entry' >&2
        exit 1
    }
    (
        cd "$vm_root"
        sha512sum --check image.sha512
    )
    rm -- "$vm_root/SHA512SUMS" "$vm_root/image.sha512"
else
    actual_sha256=$(sha256sum -- "$base_image" | cut -d ' ' -f 1)
    [[ ${actual_sha256,,} == ${provided_base_image_sha256,,} ]] || {
        printf '%s\n' 'offline Debian base image SHA-256 does not match the required digest' >&2
        exit 1
    }
    qemu-img info --output=json "$base_image" | python3 -c \
        'import json,sys; image=json.load(sys.stdin); sys.exit(0 if image.get("format")=="qcow2" and not image.get("backing-filename") else "offline base image must be a self-contained QCOW2")'
fi

qemu-img create -f qcow2 -F qcow2 -b "$base_image" "$overlay_image" >/dev/null
# The generic Debian image is roughly 3 GiB. Browser, Samba/NFS and OIDC provider tests need
# temporary copies of the daemon and pinned container layers, so give the disposable VM a
# bounded 12 GiB virtual disk. This affects only the overlay in `$vm_root`.
qemu-img resize "$overlay_image" "$disk_size" >/dev/null
if [[ -n $btrfs_disk_size ]]; then
    # This is an independent empty QCOW2 image, never a host block device. The Btrfs integration
    # test may format it only after an explicit VM-device selection.
    qemu-img create -f qcow2 "$btrfs_image" "$btrfs_disk_size" >/dev/null
fi
if [[ -n $removable_disk_size ]]; then
    # This separate sparse QCOW2 is attached as USB mass storage so Linux exposes it as removable.
    # Destructive filesystem tests may target only this explicitly attached guest device.
    qemu-img create -f qcow2 "$removable_image" "$removable_disk_size" >/dev/null
fi
ssh-keygen -q -t ed25519 -N '' -f "$ssh_key"
chmod 0600 "$ssh_key"

install --directory --mode 0700 "$vm_root/seed"
printf '%s\n' '#cloud-config' 'users:' '  - name: root' '    lock_passwd: true' \
    '    ssh_authorized_keys:' "      - $(<"$ssh_key.pub")" \
    'ssh_pwauth: false' 'disable_root: false' > "$vm_root/seed/user-data"
printf '%s\n' "instance-id: $vm_name" "local-hostname: $vm_hostname" \
    > "$vm_root/seed/meta-data"
if [[ -n $lan_mode ]]; then
    printf '%s\n' 'version: 2' 'ethernets:' '  primary:' '    match:' \
        '      macaddress: "52:54:00:12:34:56"' '    dhcp4: true' '  homekhelper-lan:' \
        '    match:' "      macaddress: '$lan_mac'" '    set-name: homekhelper-lan' \
        '    addresses:' "      - $lan_address" > "$vm_root/seed/network-config"
fi
if [[ -n $lan_links ]]; then
    printf '%s\n' 'version: 2' 'ethernets:' '  primary:' '    match:' \
        '      macaddress: "52:54:00:12:34:56"' '    dhcp4: true' > "$vm_root/seed/network-config"
    for index in "${!parsed_lan_macs[@]}"; do
        # Linux interface names are limited to IFNAMSIZ - 1 (15) bytes.  The old
        # `homekhelper-lan-$index` name is 17 bytes, so cloud-init rejected the rename and
        # silently left every multi-link topology address unconfigured.  Keep the YAML key
        # descriptive while using a short, stable device name inside the guest.
        printf '%s\n' "  homekhelper-lan-$index:" '    match:' \
            "      macaddress: '${parsed_lan_macs[$index]}'" \
            "    set-name: hkh-lan$index" '    addresses:' \
            "      - ${parsed_lan_addresses[$index]}" >> "$vm_root/seed/network-config"
    done
fi
seed_files=("$vm_root/seed/user-data" "$vm_root/seed/meta-data")
if [[ -n $lan_mode || -n $lan_links ]]; then
    seed_files+=("$vm_root/seed/network-config")
fi
xorriso -as mkisofs -quiet -volid cidata -joliet -rock -output "$seed_image" "${seed_files[@]}"
rm -rf -- "$vm_root/seed"

start_vm() {
    # Keep guest-side CPU use within the one-core acceptance budget.
    local -a qemu_args=(
        -name "$vm_name" \
        -machine accel=kvm:tcg \
        -cpu host \
        -m 4096 \
        -smp 1 \
        -drive "file=$overlay_image,format=qcow2,if=virtio" \
    )
    if [[ -n $btrfs_disk_size ]]; then
        qemu_args+=(-drive "file=$btrfs_image,format=qcow2,if=virtio")
    fi
    if [[ -n $removable_disk_size ]]; then
        qemu_args+=(
            -drive "file=$removable_image,format=qcow2,if=none,id=homekhelper-removable-test"
            -device qemu-xhci,id=homekhelper-removable-usb
            -device usb-storage,id=homekhelper-removable-device,drive=homekhelper-removable-test,bus=homekhelper-removable-usb.0,removable=on
            -qmp "unix:$qmp_socket,server=on,wait=off"
        )
    fi
    if [[ $enable_tpm2 == 1 ]]; then
        if [[ ! -s $tpm_pid_file ]] || ! kill -0 "$(<"$tpm_pid_file")" 2>/dev/null; then
            install --directory --mode 0700 "$tpm_state"
            rm -f -- "$tpm_socket" "$tpm_pid_file"
            swtpm socket --tpm2 --tpmstate "dir=$tpm_state" \
                --ctrl "type=unixio,path=$tpm_socket" --daemon --pid "file=$tpm_pid_file"
        fi
        qemu_args+=(
            -chardev "socket,id=chrtpm,path=$tpm_socket"
            -tpmdev emulator,id=tpm0,chardev=chrtpm
            -device tpm-crb,tpmdev=tpm0
        )
    fi
    if [[ -n $lan_mode ]]; then
        if [[ $lan_mode == listen ]]; then
            qemu_args+=(
                -netdev "socket,id=homekhelperlan,listen=127.0.0.1:$lan_port"
                -device "virtio-net-pci,netdev=homekhelperlan,mac=$lan_mac"
            )
        else
            qemu_args+=(
                -netdev "socket,id=homekhelperlan,connect=127.0.0.1:$lan_port"
                -device "virtio-net-pci,netdev=homekhelperlan,mac=$lan_mac"
            )
        fi
    fi
    if [[ -n $lan_links ]]; then
        for index in "${!parsed_lan_modes[@]}"; do
            if [[ ${parsed_lan_modes[$index]} == listen ]]; then
                qemu_args+=(
                    -netdev "socket,id=homekhelperlan$index,listen=127.0.0.1:${parsed_lan_ports[$index]}"
                    -device "virtio-net-pci,netdev=homekhelperlan$index,mac=${parsed_lan_macs[$index]}"
                )
            else
                qemu_args+=(
                    -netdev "socket,id=homekhelperlan$index,connect=127.0.0.1:${parsed_lan_ports[$index]}"
                    -device "virtio-net-pci,netdev=homekhelperlan$index,mac=${parsed_lan_macs[$index]}"
                )
            fi
        done
    fi
    qemu_args+=(
        -trace "events=$qemu_trace_events_file,file=$qemu_trace_log"
        -msg timestamp=on
        -chardev "file,id=serial0,path=$serial_console_log,append=on"
        -serial chardev:serial0
        -drive "file=$seed_image,media=cdrom,readonly=on"
        -nic "user${user_network_restriction},model=virtio-net-pci,hostfwd=tcp:127.0.0.1:${ssh_port}-:22" \
        -display none \
        -pidfile "$pid_file"
    )
    # QEMU 11 may select io_uring for its event-loop fd monitor even when every block
    # backend uses aio=threads. Each QEMU process creates multiple rings; under a small
    # host RLIMIT_MEMLOCK a later AioContext can fail after an earlier ring succeeds.
    # A zero per-process limit makes QEMU fall back to epoll without changing a host sysctl.
    umask 077
    cat > "$qemu_trace_events_file" <<'TRACE_EVENTS'
bdrv_co_pwritev_part
qcow2_writev_start_req
qcow2_writev_done_req
qcow2_writev_start_part
qcow2_writev_done_part
qcow2_alloc_clusters_offset
qcow2_cluster_alloc_phys
qcow2_cluster_link_l2
file_flush_fdatasync_failed
TRACE_EVENTS
    prlimit --memlock=0:0 -- qemu-system-x86_64 "${qemu_args[@]}" \
        </dev/null >>"$qemu_stderr_log" 2>&1 &
}

wait_for_ssh() {
    for _ in $(seq 1 60); do
        ssh-keyscan -T 1 -p "$ssh_port" 127.0.0.1 > "$known_hosts" 2>/dev/null || true
        if ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
            -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" \
            root@127.0.0.1 true 2>/dev/null </dev/null; then
            return 0
        fi
        sleep 1
    done
    return 1
}

start_vm
wait_for_ssh || {
    printf '%s\n' 'Debian 13 VM did not become reachable over loopback SSH' >&2
    exit 1
}

# An offline QCOW2 snapshot cannot be created while QEMU holds the image lock. Shut down the
# freshly booted guest cleanly, snapshot its cloud-init-complete state, then boot it again.
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" \
    root@127.0.0.1 'shutdown -h now' </dev/null || true
for _ in $(seq 1 60); do
    [[ ! -s $pid_file ]] || ! kill -0 "$(<"$pid_file")" 2>/dev/null && break
    sleep 1
done
[[ ! -s $pid_file ]] || ! kill -0 "$(<"$pid_file")" 2>/dev/null || {
    printf '%s\n' 'Debian 13 VM did not shut down for its baseline snapshot' >&2
    exit 1
}
qemu-img snapshot -c clean-installed "$overlay_image"
start_vm
wait_for_ssh || {
    printf '%s\n' 'Debian 13 VM did not restart after baseline snapshot' >&2
    exit 1
}
printf 'Debian 13 VM ready: ssh -i %s -p %s root@127.0.0.1\n' "$ssh_key" "$ssh_port"
trap - EXIT
