#!/usr/bin/env bash
# Install or remove the reviewed Fedora SELinux policy. Port-label state is backed up root-only
# so rollback restores the prior local override (or the distribution default) exactly.
set -Eeuo pipefail
umask 077

readonly module_name='homekhelper'
readonly port_type='homekhelper_port_t'
readonly target_port='9080'
readonly state_root='/var/lib/homekhelper-selinux'
readonly state_file="$state_root/port-state-v1"
readonly policy_directory='/usr/share/homekhelper/selinux'
readonly policy_makefile='/usr/share/selinux/devel/Makefile'
# This remains false until the typed helper APIs and critical providers pass enforcing guest tests.
readonly enforcing_integration_validated='false'

fail() {
    printf 'HomeKhelper SELinux policy: %s\n' "$1" >&2
    exit 1
}

require_root() {
    [[ $(id -u) == 0 ]] || fail 'must run as root'
}

require_tools() {
    for tool in getenforce selinuxenabled semanage semodule restorecon make; do
        command -v "$tool" >/dev/null 2>&1 || fail "required Fedora policy tool is missing: $tool"
    done
    [[ -f $policy_makefile && ! -L $policy_makefile ]] \
        || fail 'selinux-policy-devel is required to compile the shipped policy source'
}

port_type_for() {
    semanage port -l "$@" | awk -v wanted="$target_port" '
        $2 == "tcp" {
            count = split($3, entries, ",")
            for (i = 1; i <= count; i++) {
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", entries[i])
                if (entries[i] == wanted) {
                    print $1
                    found++
                }
            }
        }
        END { if (found > 1) exit 2 }
    '
}

effective_port_type() {
    local override
    override=$(port_type_for -C)
    if [[ -n $override ]]; then
        printf '%s\n' "$override"
    else
        port_type_for | sed -n '1p'
    fi
}

state_is_safe() {
    [[ -d $state_root && ! -L $state_root ]] || return 1
    [[ $(stat -c '%u:%a' "$state_root") == '0:700' ]] || return 1
    [[ -f $state_file && ! -L $state_file ]] || return 1
    [[ $(stat -c '%u:%a' "$state_file") == '0:600' ]] || return 1
}

restore_policy_contexts() {
    restorecon -F /usr/bin/homekhelperd /usr/bin/homekhelper-generation-resolver /usr/bin/corec \
        /usr/bin/homekhelper-privileged \
        || return
    if [[ -x /usr/bin/testparm ]]; then
        restorecon -F /usr/bin/testparm || return
    fi
    local path
    for path in /var/lib/homekhelper /var/lib/homekhelper-generations \
        /var/lib/homekhelper-privileged /run/homekhelper \
        /run/homekhelper-wasm-auth /etc/samba/homekhelper.d; do
        [[ -e $path || -L $path ]] || continue
        restorecon -RF "$path" || return
    done
}

read_saved_port_type() {
    state_is_safe || fail 'saved port-state record is missing, linked, or has unsafe ownership/mode'
    local version saved_type
    version=$(sed -n '1p' "$state_file")
    saved_type=$(sed -n '2p' "$state_file")
    [[ $version == 'homekhelper-selinux-port-v1' ]] || fail 'saved port-state version is invalid'
    [[ $saved_type == default || $saved_type =~ ^[a-zA-Z0-9_]+$ ]] \
        || fail 'saved SELinux port type is invalid'
    printf '%s\n' "$saved_type"
}

restore_saved_port_type() {
    local saved_type current_type
    saved_type=$(read_saved_port_type)
    current_type=$(effective_port_type)
    [[ -n $current_type ]] || fail "TCP $target_port has no effective SELinux port mapping"
    if [[ $current_type != "$port_type" ]]; then
        [[ $current_type == "$saved_type" || ($saved_type == default && $current_type == 'ocsp_port_t') ]] \
            || fail "TCP $target_port changed to unexpected SELinux type $current_type; refusing to overwrite it"
        return
    fi
    if [[ $saved_type == default ]]; then
        semanage port -d -p tcp "$target_port"
    else
        semanage port -m -t "$saved_type" -p tcp "$target_port"
    fi
    current_type=$(effective_port_type)
    if [[ $saved_type == default ]]; then
        [[ $current_type == 'ocsp_port_t' ]] \
            || fail "TCP $target_port did not return to Fedora's original ocsp_port_t mapping"
    else
        [[ $current_type == "$saved_type" ]] \
            || fail "TCP $target_port did not return to its saved mapping ($saved_type)"
    fi
}

rollback_install() {
    local status=${1:-$?}
    trap - ERR
    set +e
    if state_is_safe; then
        if ! restore_saved_port_type; then
            printf '%s\n' 'Policy install rollback is incomplete; the protected state record was kept for manual retry.' >&2
            exit "$status"
        fi
        if semodule -l | awk '{print $1}' | grep -Fxq "$module_name"; then
            if ! semodule -X 400 -r "$module_name"; then
                printf '%s\n' 'Policy module removal failed during rollback; the protected state record was kept for manual retry.' >&2
                exit "$status"
            fi
        fi
        if ! restore_policy_contexts >/dev/null 2>&1; then
            printf '%s\n' 'Policy label rollback failed; the protected state record was kept for manual retry.' >&2
            exit "$status"
        fi
        rm -f -- "$state_file"
        rmdir -- "$state_root" 2>/dev/null
    fi
    exit "$status"
}

rollback_remove() {
    local status=$?
    trap - ERR
    set +e
    local build_dir
    build_dir=$(mktemp -d /var/tmp/homekhelper-selinux-rollback.XXXXXXXX) || {
        printf '%s\n' 'Policy removal rollback could not create a build directory; the protected state record was kept.' >&2
        exit "$status"
    }
    cp -- "$policy_directory/homekhelper.te" "$policy_directory/homekhelper.fc" "$build_dir/" \
        && make -s -C "$build_dir" -f "$policy_makefile" homekhelper.pp \
        && semodule -X 400 -i "$build_dir/homekhelper.pp" \
        && semanage port -m -t "$port_type" -p tcp "$target_port" \
        && restore_policy_contexts >/dev/null 2>&1
    local restore_status=$?
    rm -rf -- "$build_dir"
    if (( restore_status != 0 )); then
        printf '%s\n' 'Policy removal rollback was incomplete; the protected state record was kept for manual retry.' >&2
    fi
    exit "$status"
}

install_policy() {
    local installed_type local_type
    [[ $enforcing_integration_validated == true ]] \
        || fail 'Enforcing activation is disabled until daemon-to-helper and essential provider operations pass the Fedora guest suite'
    [[ $(getenforce) == Enforcing ]] \
        || fail 'install is only for a Fedora SELinux Enforcing system'
    [[ -d $policy_directory && ! -L $policy_directory ]] \
        || fail "policy source directory is missing: $policy_directory"
    [[ -f $policy_directory/homekhelper.te && ! -L $policy_directory/homekhelper.te \
        && -f $policy_directory/homekhelper.fc && ! -L $policy_directory/homekhelper.fc ]] \
        || fail 'reviewed policy source files are incomplete'

    installed_type=$(effective_port_type)
    [[ -n $installed_type ]] || fail "TCP $target_port has no effective SELinux port mapping"
    if state_is_safe; then
        local_type=$(read_saved_port_type)
        [[ $installed_type == "$port_type" ]] \
            || fail 'policy state exists but TCP 9080 no longer has the HomeKhelper port type'
    else
        [[ ! -e $state_root && ! -L $state_root ]] \
            || fail 'untrusted or incomplete policy state exists; recover it manually before installation'
        [[ $installed_type == 'ocsp_port_t' ]] \
            || fail "TCP $target_port uses unexpected type $installed_type; preserving its existing policy"
        local_type=$(port_type_for -C || true)
        [[ -n $local_type ]] || local_type=default
        [[ $local_type == 'ocsp_port_t' || $local_type == default ]] \
            || fail "TCP $target_port has unexpected local override $local_type"
        if semodule -l | awk '{print $1}' | grep -Fxq "$module_name"; then
            fail 'an untracked HomeKhelper policy module is already installed; refusing to replace it'
        fi
        install -d -o root -g root -m 0700 -- "$state_root"
        local temporary_state
        temporary_state=$(mktemp "$state_root/.port-state.XXXXXXXX")
        printf 'homekhelper-selinux-port-v1\n%s\n' "$local_type" >"$temporary_state"
        chown root:root "$temporary_state"
        chmod 0600 "$temporary_state"
        mv -f -- "$temporary_state" "$state_file"
    fi

    trap rollback_install ERR
    local build_dir
    build_dir=$(mktemp -d /var/tmp/homekhelper-selinux-build.XXXXXXXX)
    cp -- "$policy_directory/homekhelper.te" "$policy_directory/homekhelper.fc" "$build_dir/"
    make -s -C "$build_dir" -f "$policy_makefile" homekhelper.pp
    semodule -X 400 -i "$build_dir/homekhelper.pp"
    restore_policy_contexts
    semanage port -m -t "$port_type" -p tcp "$target_port"
    if [[ $(effective_port_type) != "$port_type" ]]; then
        printf 'TCP %s did not receive the dedicated HomeKhelper port label.\n' "$target_port" >&2
        rollback_install 1
    fi
    rm -rf -- "$build_dir"
    trap - ERR
    printf 'Installed HomeKhelper SELinux policy and mapped TCP %s to %s.\n' "$target_port" "$port_type"
}

remove_policy() {
    local current_type build_dir
    if [[ ! -e $state_root && ! -L $state_root ]]; then
        if semodule -l | awk '{print $1}' | grep -Fxq "$module_name"; then
            fail 'policy module is installed without a saved port-state record; refusing unsafe removal'
        fi
        printf '%s\n' 'HomeKhelper SELinux policy is not installed.'
        return
    fi
    state_is_safe || fail 'saved port-state record is missing, linked, or has unsafe ownership/mode'
    current_type=$(effective_port_type)
    [[ $current_type == "$port_type" ]] \
        || fail "TCP $target_port now uses $current_type; refusing to alter an administrator mapping"
    [[ -d $policy_directory && ! -L $policy_directory ]] \
        || fail "policy source directory is missing: $policy_directory"
    build_dir=$(mktemp -d /var/tmp/homekhelper-selinux-remove.XXXXXXXX)
    cp -- "$policy_directory/homekhelper.te" "$policy_directory/homekhelper.fc" "$build_dir/"
    make -s -C "$build_dir" -f "$policy_makefile" homekhelper.pp
    trap rollback_remove ERR
    restore_saved_port_type
    semodule -X 400 -r "$module_name"
    restore_policy_contexts
    rm -f -- "$state_file"
    rmdir -- "$state_root"
    rm -rf -- "$build_dir"
    trap - ERR
    printf '%s\n' 'Removed HomeKhelper SELinux policy and restored the previous TCP 9080 mapping.'
}

require_root
require_tools
case ${1:-} in
    install) install_policy ;;
    remove) remove_policy ;;
    *) fail 'usage: homekhelper-selinux.sh {install|remove}' ;;
esac
