#!/usr/bin/env bash
# Report whether Fedora's SELinux state is known and whether HomeKhelper has
# an integration-validated policy. This helper never changes SELinux settings.
set -Eeuo pipefail

fail() {
    printf 'HomeKhelper Fedora SELinux readiness: BLOCKED: %s\n' "$1" >&2
    exit 1
}

for command_name in selinuxenabled getenforce; do
    command -v "$command_name" >/dev/null 2>&1 \
        || fail "cannot establish SELinux state because $command_name is unavailable; install policycoreutils and retry"
done

if ! selinuxenabled; then
    mode=$(getenforce 2>/dev/null) \
        || fail 'SELinux state could not be read; the installation must remain blocked until it can be determined'
    case "$mode" in
        Disabled|Permissive)
            printf 'HomeKhelper Fedora SELinux readiness: SELinux is %s; this does not validate a HomeKhelper confinement policy.\n' "$mode"
            exit 0
            ;;
        Enforcing)
            fail 'SELinux reports Enforcing but its enabled-state check disagrees; refusing to infer a safe mode'
            ;;
        *)
            fail "SELinux returned an unknown mode ($mode); refusing to infer a safe mode"
            ;;
    esac
fi

mode=$(getenforce 2>/dev/null) \
    || fail 'SELinux enforcing state could not be read; the installation must remain blocked until it can be determined'
case "$mode" in
    Enforcing)
        fail 'no HomeKhelper SELinux policy has passed Fedora service integration validation and shipped in this release; SELinux was left unchanged'
        ;;
    Permissive)
        printf '%s\n' 'HomeKhelper Fedora SELinux readiness: SELinux is Permissive; this is not an enforcing-policy validation.'
        ;;
    Disabled)
        printf '%s\n' 'HomeKhelper Fedora SELinux readiness: SELinux is Disabled; this is not an enforcing-policy validation.'
        ;;
    *)
        fail "SELinux returned an unknown mode ($mode); refusing to infer a safe mode"
        ;;
esac
