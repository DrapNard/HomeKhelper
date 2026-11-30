#!/usr/bin/env bash
# Copy and run the browser test only inside the disposable Debian VM.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
cpu2() { nice -n 19 taskset -c 2 "$@"; }

# Read-only gate for checking that the signed candidate and disposable Debian guest are ready.
# Unlike the E2E paths below, preflight never installs packages, copies files, or starts services.
if [[ ${HOMEKHELPER_UI_VM_PREFLIGHT:-0} == 1 ]]; then
    readonly source_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
    failures=0
    fail() {
        printf 'NOT READY: %s\n' "$1" >&2
        failures=$((failures + 1))
    }
    pass() { printf 'READY: %s\n' "$1"; }

    if [[ $ssh_host != 127.0.0.1 || $ssh_target != root@127.0.0.1 ]]; then
        fail 'SSH target must be root@127.0.0.1; this gate may only use the disposable VM loopback forward'
    else
        pass 'SSH target is restricted to the disposable VM loopback forward'
    fi
    if [[ ! -f $ssh_key || -L $ssh_key ]]; then
        fail "VM SSH key is missing or is a symlink: $ssh_key"
    else
        pass 'VM SSH key exists'
    fi
    if [[ ! -f $ssh_known_hosts || -L $ssh_known_hosts ]]; then
        fail "pinned VM known_hosts file is missing or is a symlink: $ssh_known_hosts"
    else
        pass 'pinned VM known_hosts file exists'
    fi

    candidate_directory=''
    candidate_daemon=''
    candidate_daemon_bytes=''
    candidate_preflight_stage=''
    cleanup_candidate_preflight() {
        if [[ -n $candidate_preflight_stage ]]; then
            rm -rf -- "$candidate_preflight_stage"
        fi
    }
    trap cleanup_candidate_preflight EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if [[ -z ${HOMEKHELPER_SIGNED_CANDIDATE_DIR:-} ]]; then
        fail 'HOMEKHELPER_SIGNED_CANDIDATE_DIR is not set'
    elif [[ ! -d $HOMEKHELPER_SIGNED_CANDIDATE_DIR || -L $HOMEKHELPER_SIGNED_CANDIDATE_DIR ]]; then
        fail 'signed candidate path must be an existing real directory'
    else
        candidate_directory="$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)"
        if [[ ! -f $candidate_directory/candidate-artifact.manifest \
            || -L $candidate_directory/candidate-artifact.manifest \
            || ! -f $candidate_directory/candidate-artifact.tar \
            || -L $candidate_directory/candidate-artifact.tar \
            || ! -f $candidate_directory/candidate-artifact.pub.pem \
            || -L $candidate_directory/candidate-artifact.pub.pem \
            || ! -f $candidate_directory/candidate-artifact.sig \
            || -L $candidate_directory/candidate-artifact.sig \
            || ! -f $candidate_directory/artifacts.sha256 \
            || -L $candidate_directory/artifacts.sha256 ]]; then
            fail 'signed candidate archive or verification evidence is missing or unsafe'
        else
            candidate_commit="$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")"
            checkout_commit="$(git -C "$source_root" rev-parse HEAD)"
            if [[ -n $candidate_commit && $candidate_commit == "$checkout_commit" ]]; then
                pass "candidate commit matches checkout ($checkout_commit)"
                if cpu2 "$source_root/tools/candidate_artifact.sh" verify "$candidate_directory"; then
                    pass 'candidate signature and payload digests verify'
                    candidate_daemon_digest_count="$(awk '$2 == "target/debug/homekhelperd" { count += 1 } END { print count + 0 }' \
                        "$candidate_directory/artifacts.sha256")"
                    candidate_daemon_digest="$(awk '$2 == "target/debug/homekhelperd" { print $1 }' \
                        "$candidate_directory/artifacts.sha256")"
                    if [[ $candidate_daemon_digest_count != 1 \
                        || ! $candidate_daemon_digest =~ ^[0-9a-f]{64}$ ]]; then
                        fail 'signed candidate inventory must contain one valid debug daemon digest'
                    else
                        candidate_preflight_stage="$(mktemp -d "${TMPDIR:-/var/tmp}/homekhelper-ui-preflight.XXXXXXXX")"
                        chmod 0700 "$candidate_preflight_stage"
                        candidate_daemon="$candidate_preflight_stage/homekhelperd"
                        if tar --extract --to-stdout \
                            --file "$candidate_directory/candidate-artifact.tar" \
                            -- target/debug/homekhelperd > "$candidate_daemon"; then
                            chmod 0600 "$candidate_daemon"
                            extracted_candidate_daemon_digest="$(sha256sum -- "$candidate_daemon" \
                                | cut -d ' ' -f 1)"
                            if [[ $extracted_candidate_daemon_digest == "$candidate_daemon_digest" ]]; then
                                candidate_daemon_bytes="$(wc -c < "$candidate_daemon")"
                                pass "signed candidate daemon extracted and digest verified ($candidate_daemon_bytes bytes)"
                            else
                                fail 'extracted candidate daemon digest differs from the signed artifact inventory'
                            fi
                        else
                            fail 'signed candidate archive does not contain a readable debug daemon'
                        fi
                    fi
                else
                    fail 'candidate signature or payload digest verification failed'
                fi
            else
                fail "candidate commit (${candidate_commit:-missing}) does not match checkout ($checkout_commit); skipping expensive artifact digest verification"
            fi
        fi
    fi

    ssh_options=(-F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port")
    if [[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 && -f $ssh_key && -f $ssh_known_hosts ]]; then
        if guest_info="$(ssh "${ssh_options[@]}" "$ssh_target" \
            'virt=$(systemd-detect-virt --vm) || exit 10; . /etc/os-release || exit 11; printf "%s %s %s %s\\n" "$virt" "$ID" "$VERSION_ID" "$(command -v chromium >/dev/null && echo chromium-ready || echo chromium-missing)"' 2>&1)"; then
            read -r guest_virt guest_os guest_version chromium_status <<<"$guest_info"
            if [[ $guest_virt == qemu || $guest_virt == kvm ]] && [[ $guest_os == debian && $guest_version == 13 ]]; then
                pass 'reachable guest identifies as Debian 13 under QEMU/KVM'
            else
                fail "reachable guest is not Debian 13/QEMU: ${guest_info//$'\n'/ }"
            fi
            if [[ ${chromium_status:-} == chromium-ready ]]; then
                pass 'Chromium is installed in the guest'
            else
                fail 'Chromium is missing; install it in the disposable guest before running the mutating browser gate'
            fi
            if [[ -n $candidate_daemon_bytes ]]; then
                remote_available="$(ssh "${ssh_options[@]}" "$ssh_target" 'df -Pk /tmp | awk "NR == 2 { print \$4 * 1024 }"' 2>/dev/null || true)"
                if [[ $remote_available =~ ^[0-9]+$ ]] && (( remote_available >= candidate_daemon_bytes + 104857600 )); then
                    pass 'guest /tmp has room for the candidate daemon and temporary files'
                else
                    fail "guest /tmp free space is insufficient or could not be read (daemon=${candidate_daemon_bytes} bytes, available=${remote_available:-unknown})"
                fi
            fi
        else
            fail "disposable VM SSH connection failed: ${guest_info//$'\n'/ }"
        fi
    else
        fail 'cannot probe guest until loopback target, SSH key, and pinned known_hosts are configured'
    fi

    if (( failures != 0 )); then
        printf 'Preflight failed with %d unmet prerequisite(s); no VM or host state was changed.\n' "$failures" >&2
        exit 1
    fi
    printf '%s\n' 'Preflight passed; the signed-candidate browser E2E may now be started explicitly.'
    exit 0
fi

if [[ ${HOMEKHELPER_RUN_UI_CANDIDATE_VM_E2E:-0} == 1 ]]; then
    : "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set the freshly built signed candidate directory}"
    readonly source_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
    [[ -d $HOMEKHELPER_SIGNED_CANDIDATE_DIR && ! -L $HOMEKHELPER_SIGNED_CANDIDATE_DIR ]] || {
        printf '%s\n' 'signed candidate directory must be a real directory' >&2
        exit 2
    }
    readonly candidate_directory="$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)"
    readonly candidate_stage=$(mktemp -d "${TMPDIR:-/var/tmp}/homekhelper-ui-candidate.XXXXXXXX")
    readonly candidate_daemon="$candidate_stage/homekhelperd"
    readonly remote_root="/tmp/homekhelper-ui-candidate-$(id -u)-$$"
    candidate_remote_staging_started=0
    ssh_vm() {
        ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
            -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
    }
    # This read-only preflight must run before package installation, remote staging, or any
    # browser fixture can create runtime objects or apply a proxy route.
    # shellcheck source=tools/ui_candidate_caddy_preflight.sh
    source "$source_root/tools/ui_candidate_caddy_preflight.sh"
    cleanup_candidate() {
        rm -rf -- "$candidate_stage"
        if (( candidate_remote_staging_started )); then
            ssh_vm "case '$remote_root' in /tmp/homekhelper-ui-candidate-*) rm -rf -- '$remote_root';; esac" \
                >/dev/null 2>&1 || true
        fi
    }
    trap cleanup_candidate EXIT
    [[ $HOMEKHELPER_RUN_UI_CANDIDATE_VM_E2E == 1 ]] || {
        printf '%s\n' 'HOMEKHELPER_RUN_UI_CANDIDATE_VM_E2E must be 1' >&2
        exit 2
    }
    [[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] || {
        printf '%s\n' 'candidate UI E2E permits SSH only through the VM loopback forward' >&2
        exit 2
    }
    cpu2 "$source_root/tools/candidate_artifact.sh" verify "$candidate_directory"
    readonly candidate_commit="$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")"
    [[ -n $candidate_commit && $candidate_commit == "$(git -C "$source_root" rev-parse HEAD)" ]] || {
        printf '%s\n' 'signed candidate commit does not match the current checkout' >&2
        exit 2
    }
    [[ -f $candidate_directory/candidate-artifact.tar \
        && ! -L $candidate_directory/candidate-artifact.tar \
        && -f $candidate_directory/artifacts.sha256 \
        && ! -L $candidate_directory/artifacts.sha256 ]] || {
        printf '%s\n' 'signed candidate archive or artifact inventory is missing or unsafe' >&2
        exit 2
    }
    readonly candidate_artifact_sha256="$(awk '$2 == "target/debug/homekhelperd" { print $1 }' \
        "$candidate_directory/artifacts.sha256")"
    [[ $candidate_artifact_sha256 =~ ^[0-9a-f]{64}$ ]] || {
        printf '%s\n' 'signed candidate artifact inventory omits the debug daemon digest' >&2
        exit 2
    }
    tar --extract --to-stdout --file "$candidate_directory/candidate-artifact.tar" \
        -- target/debug/homekhelperd > "$candidate_daemon"
    chmod 0700 "$candidate_daemon"
    readonly candidate_sha256="$(sha256sum -- "$candidate_daemon" | cut -d ' ' -f 1)"
    [[ $candidate_sha256 == "$candidate_artifact_sha256" ]] || {
        printf '%s\n' 'extracted candidate daemon digest differs from the signed artifact inventory' >&2
        exit 2
    }
    ssh_vm 'virt=$(systemd-detect-virt --vm); case "$virt" in qemu|kvm) ;; *) exit 1 ;; esac; . /etc/os-release; test "$ID" = debian && test "$VERSION_ID" = 13' \
        || { printf '%s\n' 'candidate browser E2E requires the loopback Debian 13 QEMU guest'; exit 1; }
    if ! ui_candidate_caddy_preflight ssh_vm; then
        printf '%s\n' 'candidate browser E2E stopped before guest mutation; restore Caddy and rerun after its preflight passes' >&2
        exit 1
    fi
    ssh_vm 'if ! command -v chromium >/dev/null; then export TMPDIR=/var/tmp; apt-get update >/dev/null && apt-get install --yes chromium >/dev/null; fi'
    candidate_remote_staging_started=1
    ssh_vm "install --directory --mode 0700 '$remote_root'"
    scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
        "$candidate_daemon" tools/ui_isolated_vm_e2e.py tools/ui_browser_vm_e2e.py \
        "$ssh_target:$remote_root/"
    ssh_vm "test \"\$(sha256sum '$remote_root/homekhelperd' | cut -d ' ' -f 1)\" = '$candidate_sha256'"
    printf 'Running Debian browser suite on signed candidate commit %s, daemon SHA-256 %s\n' \
        "$candidate_commit" "$candidate_sha256"
    ssh_vm "python3 '$remote_root/ui_isolated_vm_e2e.py' --daemon '$remote_root/homekhelperd' --browser-test '$remote_root/ui_browser_vm_e2e.py'"
    cpu2 "$source_root/tools/candidate_artifact.sh" verify "$candidate_directory"
    exit 0
fi

: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"

# Browser coverage must be reproducible from the clean Debian VM snapshot rather than relying on
# Chromium having been left behind by another optional integration suite.
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    'if ! command -v chromium >/dev/null; then export TMPDIR=/var/tmp; apt-get update >/dev/null && apt-get install --yes chromium >/dev/null; fi'

scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -P "$ssh_port" tools/ui_browser_vm_e2e.py \
    "$ssh_target:/tmp/homekhelper-ui-browser-e2e.py"

# Send the credential on standard input so it is not exposed in remote command arguments.
printf '%s\0' "$HOMEKHELPER_VM_ADMIN_PASSWORD" |
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
        -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        'bash -c '"'"'IFS= read -r -d "" HOMEKHELPER_UI_PASSWORD; export HOMEKHELPER_UI_PASSWORD; exec python3 /tmp/homekhelper-ui-browser-e2e.py'"'"
