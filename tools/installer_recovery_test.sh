#!/usr/bin/env bash
# Exercise interrupted Debian install recovery inside a temporary root with local command stubs.
set -Eeuo pipefail

readonly repository_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly recovery_helper="$repository_root/packaging/recover-debian-install.sh"
readonly installer_script="$repository_root/packaging/install-debian.sh"
readonly temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-installer-recovery.XXXXXXXX")
readonly stubs="$temporary_root/stubs"
trap 'rm -rf -- "$temporary_root"' EXIT
mkdir -p -- "$stubs"

# The update transaction may start replacing system files only after the recovery copies, the
# inventory, and the complete journal have been flushed in the required order.
line_for() {
    local match
    match=$(grep -nF -- "$1" "$installer_script")
    printf '%s\n' "${match%%:*}"
}
snapshot_flush_line=$(line_for 'sync -f "$rollback_staging_directory/$key"')
inventory_flush_line=$(line_for 'sync -f "$inventory_source"')
manifest_flush_line=$(line_for 'sync -f "$manifest_temporary"')
manifest_rename_line=$(line_for 'mv -f -- "$manifest_temporary" "$rollback_staging_directory/manifest"')
publish_line=$(line_for 'mv -T -- "$rollback_staging_directory" "$rollback_directory"')
parent_flush_line=$(line_for 'sync -f /var/tmp')
first_replacement_line=$(line_for 'install_atomically "$recovery_helper" "$recovery_target" 0755')
mapfile -t staging_directory_flush_lines < <(
    grep -nF -- 'sync -f "$rollback_staging_directory"' "$installer_script" | cut -d: -f1
)
[[ ${#staging_directory_flush_lines[@]} == 2 ]] \
    || { printf '%s\n' 'installer must flush its staging directory before and after manifest publication' >&2; exit 1; }
(( snapshot_flush_line < staging_directory_flush_lines[0] \
    && staging_directory_flush_lines[0] < inventory_flush_line \
    && inventory_flush_line < manifest_flush_line \
    && manifest_flush_line < manifest_rename_line \
    && manifest_rename_line < staging_directory_flush_lines[1] \
    && staging_directory_flush_lines[1] < publish_line \
    && publish_line < parent_flush_line \
    && parent_flush_line < first_replacement_line )) \
    || { printf '%s\n' 'installer can replace targets before its recovery snapshot is durable' >&2; exit 1; }

# The candidate artifact inventory is needed as an install source but is not a rollback snapshot.
# Keeping it inside the journal makes the recovery helper reject every post-manifest interruption
# as an unexpected entry, so stage it in the root-private runtime lock directory instead.
inventory_source_assignment=$(grep -F 'inventory_source=$(mktemp ' "$installer_script")
[[ $inventory_source_assignment == *'"$install_lock_directory/installed-artifacts.'* ]] \
    || { printf '%s\n' 'candidate inventory staging file must stay outside the rollback journal' >&2; exit 1; }
! grep -Fq 'inventory_source="$rollback_directory/' "$installer_script" \
    || { printf '%s\n' 'candidate inventory staging file is still inside the rollback journal' >&2; exit 1; }
grep -Fq 'for helper in recover-debian-install.sh installer-health.sh; do' "$installer_script" \
    || { printf '%s\n' 'installed artifact inventory omits privileged recovery helpers' >&2; exit 1; }
grep -Fq "printf '%s  usr/bin/homekhelper-diagnostics\\n' \"\$digest\"" "$installer_script" \
    || { printf '%s\n' 'installed artifact inventory omits the diagnostics command' >&2; exit 1; }
grep -Fq "printf '%s  usr/lib/homekhelper/%s\\n' \"\$digest\" \"\$helper\"" "$installer_script" \
    || { printf '%s\n' 'installed artifact inventory does not digest privileged recovery helpers' >&2; exit 1; }
grep -Fq 'homekhelper-installer-recovery.service' "$installer_script" \
    || { printf '%s\n' 'installer does not deploy the boot recovery unit' >&2; exit 1; }
grep -Fq 'systemctl enable homekhelper-installer-recovery.service' "$installer_script" \
    || { printf '%s\n' 'installer does not enable boot recovery transactionally' >&2; exit 1; }
grep -Fq 'ExecStart=/usr/lib/homekhelper/recover-debian-install.sh --recover --boot-recover --skip-if-locked' \
    "$repository_root/packaging/systemd/homekhelper-installer-recovery.service" \
    || { printf '%s\n' 'boot recovery unit does not invoke the constrained recovery helper' >&2; exit 1; }
grep -Fq 'Requires=homekhelper-installer-recovery.service' \
    "$repository_root/packaging/systemd/homekhelperd.service" \
    || { printf '%s\n' 'daemon startup is not gated on boot recovery' >&2; exit 1; }
grep -Fq 'Requires=homekhelper-installer-recovery.service' \
    "$repository_root/packaging/systemd/homekhelper-privileged.service" \
    || { printf '%s\n' 'privileged helper startup is not gated on boot recovery' >&2; exit 1; }

grep -Fq 'usr/lib/homekhelper/installer-health.sh' "$recovery_helper" \
    || { printf '%s\n' 'recovery does not allowlist the installed health probe' >&2; exit 1; }
grep -Fq 'elif homekhelper_probe_health_without_curl 9080' "$recovery_helper" \
    || { printf '%s\n' 'recovery can discard its rollback journal without checking health when curl is absent' >&2; exit 1; }
! grep -Fq '&& command -v curl' "$recovery_helper" \
    || { printf '%s\n' 'recovery still skips health verification when curl is absent' >&2; exit 1; }

cat > "$stubs/systemctl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$TEST_SYSTEMCTL_LOG"
case "${1:-}" in
    is-active)
        if [[ ${TEST_SERVICE_ACTIVE:-yes} == yes ]]; then
            exit 0
        fi
        exit 3
        ;;
    show)
        case "${2:-}" in
            --property=ActiveState) printf '%s\n' "${TEST_SYSTEMCTL_ACTIVE_STATE:-inactive}" ;;
            *) printf '%s\n' "${TEST_SYSTEMCTL_LOAD_STATE:-loaded}" ;;
        esac
        ;;
    stop) [[ ${TEST_SYSTEMCTL_STOP_FAILURE:-no} != yes ]] ;;
    *) exit 0 ;;
esac
STUB
cat > "$stubs/curl" <<'STUB'
#!/usr/bin/env bash
if (( ${TEST_CURL_FAILURES:-0} > 0 )); then
    count=0
    [[ ! -f ${TEST_CURL_COUNT_FILE:-} ]] || read -r count < "$TEST_CURL_COUNT_FILE"
    count=$((count + 1))
    printf '%s\n' "$count" > "$TEST_CURL_COUNT_FILE"
    if (( count <= TEST_CURL_FAILURES )); then
        printf '%s\n' 'curl: connection refused' >&2
        exit 7
    fi
fi
printf '%s\n' "${TEST_HEALTH:-{\"status\":\"ok\"}}"
STUB
cat > "$stubs/sync" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$TEST_SYNC_LOG"
exec "$TEST_REAL_SYNC" "$@"
STUB
export TEST_REAL_FIND=$(command -v find)
cat > "$stubs/find" <<'STUB'
#!/usr/bin/env bash
case "${TEST_FIND_FAILURE_STAGE:-}" in
    discovery)
        if [[ ${1:-} == */var/tmp ]]; then
            printf '%s\0' "$1/homekhelper-installer-rollback.partial-result"
            exit 23
        fi
        ;;
    journal)
        if [[ ${1:-} == */homekhelper-installer-rollback.find-journal ]]; then
            printf '%s\0' manifest
            exit 23
        fi
        ;;
esac
exec "$TEST_REAL_FIND" "$@"
STUB
chmod 0755 "$stubs/systemctl" "$stubs/curl" "$stubs/sync" "$stubs/find"

sha() { sha256sum -- "$1" | cut -d' ' -f1; }
make_fixture() {
    local root=$1 transaction=$2 directory
    directory="$root/var/tmp/$transaction"
    mkdir -p -- "$root/usr/bin" "$root/usr/lib/homekhelper" \
        "$root/etc/systemd/system" "$directory"
    chmod 0700 "$directory"

    printf '%s\n' 'previous daemon' > "$root/usr/bin/homekhelperd"
    chmod 0711 "$root/usr/bin/homekhelperd"
    cp -a -- "$root/usr/bin/homekhelperd" "$directory/_usr_bin_homekhelperd"
    printf '%s\n' 'new daemon' > "$root/usr/bin/homekhelperd"
    chmod 0755 "$root/usr/bin/homekhelperd"

    printf '%s\n' 'previous diagnostics command' > "$root/usr/bin/homekhelper-diagnostics"
    chmod 0711 "$root/usr/bin/homekhelper-diagnostics"
    cp -a -- "$root/usr/bin/homekhelper-diagnostics" "$directory/_usr_bin_homekhelper-diagnostics"
    printf '%s\n' 'new diagnostics command' > "$root/usr/bin/homekhelper-diagnostics"
    chmod 0755 "$root/usr/bin/homekhelper-diagnostics"

    printf '%s\n' 'new resolver' > "$root/usr/bin/homekhelper-generation-resolver"
    chmod 0755 "$root/usr/bin/homekhelper-generation-resolver"

    printf '%s\n' 'previous artifact inventory' > "$root/usr/lib/homekhelper/installed-artifacts.sha256"
    chmod 0644 "$root/usr/lib/homekhelper/installed-artifacts.sha256"
    cp -a -- "$root/usr/lib/homekhelper/installed-artifacts.sha256" \
        "$directory/_usr_lib_homekhelper_installed-artifacts.sha256"
    printf '%s\n' 'candidate artifact inventory' > "$root/usr/lib/homekhelper/installed-artifacts.sha256"

    printf '%s\n' 'old daemon unit' > "$root/etc/systemd/system/homekhelperd.service"
    chmod 0640 "$root/etc/systemd/system/homekhelperd.service"
    cp -a -- "$root/etc/systemd/system/homekhelperd.service" \
        "$directory/_etc_systemd_system_homekhelperd.service"
    printf '%s\n' 'new daemon unit' > "$root/etc/systemd/system/homekhelperd.service"
    chmod 0644 "$root/etc/systemd/system/homekhelperd.service"

    printf '%s\n' 'old recovery unit' > "$root/etc/systemd/system/homekhelper-installer-recovery.service"
    chmod 0640 "$root/etc/systemd/system/homekhelper-installer-recovery.service"
    cp -a -- "$root/etc/systemd/system/homekhelper-installer-recovery.service" \
        "$directory/_etc_systemd_system_homekhelper-installer-recovery.service"
    printf '%s\n' 'new recovery unit' > "$root/etc/systemd/system/homekhelper-installer-recovery.service"
    chmod 0644 "$root/etc/systemd/system/homekhelper-installer-recovery.service"

    printf '%s\n' 'new shared storage mount unit' \
        > "$root/etc/systemd/system/mnt-homekhelper-storage.mount"
    chmod 0644 "$root/etc/systemd/system/mnt-homekhelper-storage.mount"

    {
        printf '%s\n' 'format homekhelper-installer-recovery-v1'
        printf 'file usr/bin/homekhelperd present %s %s\n' \
            "$(sha "$root/usr/bin/homekhelperd")" "$(sha "$directory/_usr_bin_homekhelperd")"
        printf 'file usr/bin/homekhelper-diagnostics present %s %s\n' \
            "$(sha "$root/usr/bin/homekhelper-diagnostics")" \
            "$(sha "$directory/_usr_bin_homekhelper-diagnostics")"
        printf 'file usr/bin/homekhelper-generation-resolver absent %s -\n' \
            "$(sha "$root/usr/bin/homekhelper-generation-resolver")"
        printf 'file usr/lib/homekhelper/installed-artifacts.sha256 present %s %s\n' \
            "$(sha "$root/usr/lib/homekhelper/installed-artifacts.sha256")" \
            "$(sha "$directory/_usr_lib_homekhelper_installed-artifacts.sha256")"
        printf 'file usr/bin/homekhelper-privileged absent %s -\n' "$(sha /bin/true)"
        printf 'file usr/lib/homekhelper/recover-debian-install.sh absent %s -\n' "$(sha /bin/true)"
        printf 'file etc/systemd/system/homekhelper-privileged.service absent %s -\n' "$(sha /bin/true)"
        printf 'file etc/systemd/system/homekhelperd.service present %s %s\n' \
            "$(sha "$root/etc/systemd/system/homekhelperd.service")" \
            "$(sha "$directory/_etc_systemd_system_homekhelperd.service")"
        printf 'file etc/systemd/system/homekhelper-installer-recovery.service present %s %s\n' \
            "$(sha "$root/etc/systemd/system/homekhelper-installer-recovery.service")" \
            "$(sha "$directory/_etc_systemd_system_homekhelper-installer-recovery.service")"
        printf 'file etc/systemd/system/mnt-homekhelper-storage.mount absent %s -\n' \
            "$(sha "$root/etc/systemd/system/mnt-homekhelper-storage.mount")"
        printf '%s\n' 'service homekhelper-privileged.service active enabled'
        printf '%s\n' 'service homekhelperd.service active enabled'
        printf '%s\n' 'service homekhelper-installer-recovery.service active enabled'
        printf '%s\n' ready
    } > "$directory/manifest"
    chmod 0600 "$directory/manifest"
}

make_v2_luks_fixture() {
    local root=$1 transaction=$2 directory unit_target unit_hash
    make_fixture "$root" "$transaction"
    directory="$root/var/tmp/$transaction"
    unit_target="$root/etc/systemd/system/homekhelper-luks-boot@.service"
    cp -- "$repository_root/packaging/systemd/homekhelper-luks-boot@.service" "$unit_target"
    chmod 0644 "$unit_target"
    unit_hash=$(sha "$unit_target")
    sed -i 's/format homekhelper-installer-recovery-v1/format homekhelper-installer-recovery-v2/' \
        "$directory/manifest"
    sed -i '$d' "$directory/manifest"
    printf 'file etc/systemd/system/homekhelper-luks-boot@.service absent %s -\n' \
        "$unit_hash" >> "$directory/manifest"
    printf '%s\n' 'service homekhelper-luks-boot@archive.service inactive enabled' \
        >> "$directory/manifest"
    printf '%s\n' ready >> "$directory/manifest"
    chmod 0600 "$directory/manifest"
}

export TEST_SYSTEMCTL_LOG="$temporary_root/systemctl.log"
export TEST_SYNC_LOG="$temporary_root/sync.log"
export TEST_REAL_SYNC=$(command -v sync)
export PATH="$stubs:$PATH"
: > "$TEST_SYSTEMCTL_LOG"
: > "$TEST_SYNC_LOG"

# Exercise the same unit-stop function used by install-debian.sh's in-process rollback. A stop
# error or indeterminate systemd state must block file replacement; a truly absent optional unit
# is the only state that can be skipped safely.
stop_function=$(sed -n '/^stop_transaction_units() {$/,/^}$/p' "$installer_script")
[[ -n $stop_function ]] \
    || { printf '%s\n' 'installer rollback stop function is missing' >&2; exit 1; }
rollback_function=$(sed -n '/^finish_install() {$/,/^}$/p' "$installer_script")
grep -Fq 'if ! stop_transaction_units "${state_units[@]}"; then' <<<"$rollback_function" \
    || { printf '%s\n' 'installer rollback does not require every transaction unit to stop' >&2; exit 1; }
grep -Fq 'preserving the recovery snapshot without replacing files' <<<"$rollback_function" \
    || { printf '%s\n' 'failed installer rollback does not preserve the recovery snapshot' >&2; exit 1; }
stop_guard_line=$(grep -nF 'if ! stop_transaction_units' <<<"$rollback_function" | cut -d: -f1)
restore_loop_line=$(grep -nF 'for target in "${install_targets[@]}"; do' <<<"$rollback_function" | cut -d: -f1)
(( stop_guard_line < restore_loop_line )) \
    || { printf '%s\n' 'installer rollback can replace files before stopping its units' >&2; exit 1; }
eval "$stop_function"
: > "$TEST_SYSTEMCTL_LOG"
if TEST_SYSTEMCTL_STOP_FAILURE=yes stop_transaction_units \
    homekhelper-privileged.service homekhelperd.service; then
    printf '%s\n' 'installer rollback accepted a failed service stop' >&2
    exit 1
fi
grep -Fxq 'stop homekhelperd.service' "$TEST_SYSTEMCTL_LOG"
grep -Fxq 'stop homekhelper-privileged.service' "$TEST_SYSTEMCTL_LOG"
: > "$TEST_SYSTEMCTL_LOG"
if TEST_SYSTEMCTL_LOAD_STATE=error stop_transaction_units homekhelperd.service; then
    printf '%s\n' 'installer rollback accepted an indeterminate systemd load state' >&2
    exit 1
fi
if grep -Fxq 'stop homekhelperd.service' "$TEST_SYSTEMCTL_LOG"; then
    printf '%s\n' 'installer rollback attempted to modify files after an unknown unit state' >&2
    exit 1
fi
TEST_SYSTEMCTL_LOAD_STATE=not-found stop_transaction_units homekhelper-builder.service
if grep -Fxq 'stop homekhelper-builder.service' "$TEST_SYSTEMCTL_LOG"; then
    printf '%s\n' 'installer rollback tried to stop an absent optional service' >&2
    exit 1
fi

readonly success_root="$temporary_root/success-root"
readonly success_transaction='homekhelper-installer-rollback.fixture'
mkdir -p -- "$success_root"
make_fixture "$success_root" "$success_transaction"
"$recovery_helper" --recover --root "$success_root" > "$temporary_root/recovery.out"
grep -Fxq 'previous daemon' "$success_root/usr/bin/homekhelperd"
[[ $(stat -c '%a' "$success_root/usr/bin/homekhelperd") == 711 ]]
grep -Fxq 'previous diagnostics command' "$success_root/usr/bin/homekhelper-diagnostics"
[[ $(stat -c '%a' "$success_root/usr/bin/homekhelper-diagnostics") == 711 ]]
grep -Fxq 'old daemon unit' "$success_root/etc/systemd/system/homekhelperd.service"
[[ ! -e $success_root/etc/systemd/system/mnt-homekhelper-storage.mount ]]
grep -Fxq 'previous artifact inventory' \
    "$success_root/usr/lib/homekhelper/installed-artifacts.sha256"
[[ ! -e $success_root/usr/bin/homekhelper-generation-resolver ]]
[[ ! -e $success_root/var/tmp/$success_transaction ]]
grep -Fxq 'daemon-reload' "$TEST_SYSTEMCTL_LOG"
grep -Fxq 'reset-failed homekhelperd.service' "$TEST_SYSTEMCTL_LOG"
grep -Fxq 'restart homekhelperd.service' "$TEST_SYSTEMCTL_LOG"
reset_failed_line=$(grep -nFx 'reset-failed homekhelperd.service' "$TEST_SYSTEMCTL_LOG" | cut -d: -f1)
restart_line=$(grep -nFx 'restart homekhelperd.service' "$TEST_SYSTEMCTL_LOG" | cut -d: -f1)
(( reset_failed_line < restart_line ))
grep -Fxq 'enable homekhelperd.service' "$TEST_SYSTEMCTL_LOG"
grep -Fxq 'stop homekhelper-privileged.service' "$TEST_SYSTEMCTL_LOG"
grep -Fxq -- "-f -- $success_root/usr/bin/homekhelperd" "$TEST_SYNC_LOG"
grep -Fxq -- "-f -- $success_root/etc/systemd/system" "$TEST_SYNC_LOG"
grep -Fxq -- "-f -- $success_root/var/tmp" "$TEST_SYNC_LOG"

# Boot recovery is ordered ahead of both HomeKhelper services. It restores a complete interrupted
# update without stopping/restarting a unit from its own startup dependency chain, and a second
# boot-helper invocation is an idempotent no-op.
readonly boot_root="$temporary_root/boot-recovery-root"
readonly boot_transaction='homekhelper-installer-rollback.boot-recovery'
mkdir -p -- "$boot_root"
make_fixture "$boot_root" "$boot_transaction"
: > "$TEST_SYSTEMCTL_LOG"
"$recovery_helper" --recover --boot-recover --root "$boot_root" \
    > "$temporary_root/boot-recovery.out"
grep -Fxq 'previous daemon' "$boot_root/usr/bin/homekhelperd"
grep -Fxq 'old recovery unit' \
    "$boot_root/etc/systemd/system/homekhelper-installer-recovery.service"
[[ ! -e $boot_root/var/tmp/$boot_transaction ]]
grep -Fq 'restored before systemd starts the services' "$temporary_root/boot-recovery.out"
! grep -E '^(stop|restart|start) ' "$TEST_SYSTEMCTL_LOG"
boot_commands_after_recovery=$(wc -l < "$TEST_SYSTEMCTL_LOG")
"$recovery_helper" --recover --boot-recover --root "$boot_root" \
    > "$temporary_root/boot-recovery-idempotent.out"
[[ $(wc -l < "$TEST_SYSTEMCTL_LOG") == "$boot_commands_after_recovery" ]]
[[ ! -e $boot_root/var/tmp/$boot_transaction ]]

# A corrupt journal or already-running core service blocks boot recovery before any package file
# is changed. Systemd must then fail closed instead of launching a mixed install.
readonly boot_corrupt_root="$temporary_root/boot-corrupt-root"
readonly boot_corrupt_transaction='homekhelper-installer-rollback.boot-corrupt'
mkdir -p -- "$boot_corrupt_root"
make_fixture "$boot_corrupt_root" "$boot_corrupt_transaction"
printf '%s\n' 'corrupt boot snapshot' \
    >> "$boot_corrupt_root/var/tmp/$boot_corrupt_transaction/_usr_bin_homekhelperd"
: > "$TEST_SYSTEMCTL_LOG"
if "$recovery_helper" --recover --boot-recover --root "$boot_corrupt_root" \
    > "$temporary_root/boot-corrupt.out" 2>&1; then
    printf '%s\n' 'boot recovery accepted a corrupt snapshot' >&2
    exit 1
fi
grep -Fq 'recovery snapshot digest mismatch' "$temporary_root/boot-corrupt.out"
grep -Fxq 'new daemon' "$boot_corrupt_root/usr/bin/homekhelperd"
[[ -d $boot_corrupt_root/var/tmp/$boot_corrupt_transaction ]]
! grep -E '^(stop|restart|start) ' "$TEST_SYSTEMCTL_LOG"

readonly boot_active_root="$temporary_root/boot-active-root"
readonly boot_active_transaction='homekhelper-installer-rollback.boot-active'
mkdir -p -- "$boot_active_root"
make_fixture "$boot_active_root" "$boot_active_transaction"
: > "$TEST_SYSTEMCTL_LOG"
if TEST_SYSTEMCTL_ACTIVE_STATE=active "$recovery_helper" \
    --recover --boot-recover --root "$boot_active_root" \
    > "$temporary_root/boot-active.out" 2>&1; then
    printf '%s\n' 'boot recovery rewrote binaries while a HomeKhelper service was active' >&2
    exit 1
fi
grep -Fq 'is already active during boot recovery' "$temporary_root/boot-active.out"
grep -Fxq 'new daemon' "$boot_active_root/usr/bin/homekhelperd"
[[ -d $boot_active_root/var/tmp/$boot_active_transaction ]]
! grep -E '^(stop|restart|start) ' "$TEST_SYSTEMCTL_LOG"

# Version two recovery journals require the installed LUKS template and accept only validated
# per-volume unit instances. The template remains uninstalled/disabled if it was originally absent.
readonly v2_root="$temporary_root/v2-root"
readonly v2_transaction='homekhelper-installer-rollback.v2'
mkdir -p -- "$v2_root"
make_v2_luks_fixture "$v2_root" "$v2_transaction"
"$recovery_helper" --recover --root "$v2_root" > "$temporary_root/v2-recovery.out"
[[ ! -e $v2_root/etc/systemd/system/homekhelper-luks-boot@.service ]]
grep -Fxq 'enable homekhelper-luks-boot@archive.service' "$TEST_SYSTEMCTL_LOG"
[[ ! -e $v2_root/var/tmp/$v2_transaction ]]

# A request-scoped buildd unit is restored with the same UUID, asynchronously, because the
# template is a oneshot job and recovery must not wait for its build to finish.
readonly buildd_root="$temporary_root/buildd-root"
readonly buildd_transaction='homekhelper-installer-rollback.buildd'
readonly buildd_request_id='248e892d-13a1-4c65-ae04-3a19ce8a5a76'
mkdir -p -- "$buildd_root"
make_fixture "$buildd_root" "$buildd_transaction"
sed -i '$d' "$buildd_root/var/tmp/$buildd_transaction/manifest"
printf 'service homekhelper-buildd@%s.service active disabled\n' "$buildd_request_id" \
    >> "$buildd_root/var/tmp/$buildd_transaction/manifest"
printf '%s\n' ready >> "$buildd_root/var/tmp/$buildd_transaction/manifest"
chmod 0600 "$buildd_root/var/tmp/$buildd_transaction/manifest"
: > "$TEST_SYSTEMCTL_LOG"
"$recovery_helper" --recover --root "$buildd_root" > "$temporary_root/buildd-recovery.out"
grep -Fxq "stop homekhelper-buildd@$buildd_request_id.service" "$TEST_SYSTEMCTL_LOG"
grep -Fxq "start --no-block homekhelper-buildd@$buildd_request_id.service" "$TEST_SYSTEMCTL_LOG"
! grep -Fxq "restart homekhelper-buildd@$buildd_request_id.service" "$TEST_SYSTEMCTL_LOG"
[[ ! -e $buildd_root/var/tmp/$buildd_transaction ]]

# Reject malformed buildd unit instances before stopping any service.
readonly invalid_buildd_root="$temporary_root/invalid-buildd-root"
readonly invalid_buildd_transaction='homekhelper-installer-rollback.invalid-buildd'
mkdir -p -- "$invalid_buildd_root"
make_fixture "$invalid_buildd_root" "$invalid_buildd_transaction"
sed -i '$d' "$invalid_buildd_root/var/tmp/$invalid_buildd_transaction/manifest"
printf '%s\n' 'service homekhelper-buildd@not-a-uuid.service active disabled' \
    >> "$invalid_buildd_root/var/tmp/$invalid_buildd_transaction/manifest"
printf '%s\n' ready >> "$invalid_buildd_root/var/tmp/$invalid_buildd_transaction/manifest"
chmod 0600 "$invalid_buildd_root/var/tmp/$invalid_buildd_transaction/manifest"
: > "$TEST_SYSTEMCTL_LOG"
if "$recovery_helper" --recover --root "$invalid_buildd_root" \
    > "$temporary_root/invalid-buildd.out" 2>&1; then
    printf '%s\n' 'recovery accepted a malformed buildd request UUID' >&2
    exit 1
fi
grep -Fq 'recovery manifest contains an invalid buildd request unit' \
    "$temporary_root/invalid-buildd.out"
[[ ! -s $TEST_SYSTEMCTL_LOG ]]
[[ -d $invalid_buildd_root/var/tmp/$invalid_buildd_transaction ]]

# If systemd cannot stop the running daemon, recovery must not replace its executable or discard
# the journal. The operator can retry once the stop failure is resolved.
readonly stop_failure_root="$temporary_root/stop-failure-root"
readonly stop_failure_transaction='homekhelper-installer-rollback.stop-failure'
mkdir -p -- "$stop_failure_root"
make_fixture "$stop_failure_root" "$stop_failure_transaction"
: > "$TEST_SYSTEMCTL_LOG"
if TEST_SYSTEMCTL_STOP_FAILURE=yes "$recovery_helper" --recover --root "$stop_failure_root" \
    > "$temporary_root/stop-failure.out" 2>&1; then
    printf '%s\n' 'recovery replaced files after systemd failed to stop the running daemon' >&2
    exit 1
fi
grep -Fq 'cannot stop homekhelperd.service before restoring interrupted install files' \
    "$temporary_root/stop-failure.out"
grep -Fxq 'new daemon' "$stop_failure_root/usr/bin/homekhelperd"
[[ -d $stop_failure_root/var/tmp/$stop_failure_transaction ]]
if grep -Fxq 'daemon-reload' "$TEST_SYSTEMCTL_LOG"; then
    printf '%s\n' 'recovery reloaded systemd despite the failed service stop' >&2
    exit 1
fi

# A daemon can take several seconds to bind its health endpoint after systemd reports it started.
readonly delayed_root="$temporary_root/delayed-root"
readonly delayed_transaction='homekhelper-installer-rollback.delayed'
readonly delayed_curl_count="$temporary_root/delayed-curl-count"
mkdir -p -- "$delayed_root"
make_fixture "$delayed_root" "$delayed_transaction"
TEST_CURL_FAILURES=3 TEST_CURL_COUNT_FILE="$delayed_curl_count" \
    "$recovery_helper" --recover --root "$delayed_root" \
    > "$temporary_root/delayed-recovery.out"
[[ $(<"$delayed_curl_count") == 4 ]]
grep -Fq 'restored daemon health endpoint passed after 4 attempt(s)' \
    "$temporary_root/delayed-recovery.out"
[[ ! -e $delayed_root/var/tmp/$delayed_transaction ]]

# Standalone recovery must not inspect or replay a snapshot while another installer owns the
# appliance transaction lock.
readonly locked_root="$temporary_root/locked-root"
mkdir -p -- "$locked_root/run/homekhelper-installer"
chmod 0700 -- "$locked_root/run/homekhelper-installer"
exec {test_lock_fd}> "$locked_root/run/homekhelper-installer/installer.lock"
flock --nonblock "$test_lock_fd"
if "$recovery_helper" --recover --root "$locked_root" >"$temporary_root/locked.out" 2>&1; then
    printf '%s\n' 'recovery proceeded while another installer held the transaction lock' >&2
    exit 1
fi
grep -Fq 'another HomeKhelper install or recovery transaction is already running' \
    "$temporary_root/locked.out"
exec {test_lock_fd}>&-
"$recovery_helper" --recover --root "$locked_root"

# The systemd dependency can run while the first installer is finishing its own service restart.
# Its explicit skip-on-contention mode must not deadlock that installer or consume the journal;
# after the lock is released, the same boot helper can replay the transaction.
readonly boot_locked_root="$temporary_root/boot-locked-root"
readonly boot_locked_transaction='homekhelper-installer-rollback.boot-locked'
mkdir -p -- "$boot_locked_root"
make_fixture "$boot_locked_root" "$boot_locked_transaction"
mkdir -p -- "$boot_locked_root/run/homekhelper-installer"
chmod 0700 -- "$boot_locked_root/run/homekhelper-installer"
exec {boot_test_lock_fd}> "$boot_locked_root/run/homekhelper-installer/installer.lock"
flock --nonblock "$boot_test_lock_fd"
: > "$TEST_SYSTEMCTL_LOG"
"$recovery_helper" --recover --boot-recover --skip-if-locked --root "$boot_locked_root" \
    > "$temporary_root/boot-locked.out"
grep -Fq 'boot recovery deferred while an installer transaction owns the lock' \
    "$temporary_root/boot-locked.out"
grep -Fxq 'new daemon' "$boot_locked_root/usr/bin/homekhelperd"
[[ -d $boot_locked_root/var/tmp/$boot_locked_transaction ]]
! grep -E '^(stop|restart|start) ' "$TEST_SYSTEMCTL_LOG"
exec {boot_test_lock_fd}>&-
"$recovery_helper" --recover --boot-recover --skip-if-locked --root "$boot_locked_root" \
    > "$temporary_root/boot-lock-released.out"
grep -Fxq 'previous daemon' "$boot_locked_root/usr/bin/homekhelperd"
[[ ! -e $boot_locked_root/var/tmp/$boot_locked_transaction ]]

# Refuse to remove a changed file at a path that was absent before the interrupted install.
readonly conflict_root="$temporary_root/conflict-root"
readonly conflict_transaction='homekhelper-installer-rollback.conflict'
mkdir -p -- "$conflict_root"
make_fixture "$conflict_root" "$conflict_transaction"
printf '%s\n' 'operator data' > "$conflict_root/usr/bin/homekhelper-generation-resolver"
commands_before_conflict=$(wc -l < "$TEST_SYSTEMCTL_LOG")
if "$recovery_helper" --recover --root "$conflict_root" > /dev/null 2>&1; then
    printf '%s\n' 'recovery deleted an unrecognized file at an originally absent path' >&2
    exit 1
fi
[[ $(wc -l < "$TEST_SYSTEMCTL_LOG") == "$commands_before_conflict" ]]
grep -Fxq 'operator data' "$conflict_root/usr/bin/homekhelper-generation-resolver"
[[ -d $conflict_root/var/tmp/$conflict_transaction ]]

# Snapshot corruption is detected before any service is stopped or any target is modified.
readonly corrupt_root="$temporary_root/corrupt-snapshot-root"
readonly corrupt_transaction='homekhelper-installer-rollback.corrupt'
mkdir -p -- "$corrupt_root"
make_fixture "$corrupt_root" "$corrupt_transaction"
printf '%s\n' 'corrupt snapshot bytes' \
    >> "$corrupt_root/var/tmp/$corrupt_transaction/_usr_bin_homekhelperd"
commands_before_corruption=$(wc -l < "$TEST_SYSTEMCTL_LOG")
if "$recovery_helper" --recover --root "$corrupt_root" > "$temporary_root/corrupt.out" 2>&1; then
    printf '%s\n' 'recovery accepted a snapshot with an invalid content digest' >&2
    exit 1
fi
grep -Fq 'recovery snapshot digest mismatch: usr/bin/homekhelperd' "$temporary_root/corrupt.out"
[[ $(wc -l < "$TEST_SYSTEMCTL_LOG") == "$commands_before_corruption" ]]
grep -Fxq 'new daemon' "$corrupt_root/usr/bin/homekhelperd"
[[ -d $corrupt_root/var/tmp/$corrupt_transaction ]]

# A successful replay deletes the journal directory. Preserve unexpected user data and refuse
# before any service is stopped or install target is changed.
readonly unexpected_entry_root="$temporary_root/unexpected-entry-root"
readonly unexpected_entry_transaction='homekhelper-installer-rollback.unexpected-entry'
mkdir -p -- "$unexpected_entry_root"
make_fixture "$unexpected_entry_root" "$unexpected_entry_transaction"
printf '%s\n' 'keep this evidence' \
    > "$unexpected_entry_root/var/tmp/$unexpected_entry_transaction/operator-note"
: > "$TEST_SYSTEMCTL_LOG"
if "$recovery_helper" --recover --root "$unexpected_entry_root" \
    > "$temporary_root/unexpected-entry.out" 2>&1; then
    printf '%s\n' 'recovery deleted an unexpected file from its rollback journal' >&2
    exit 1
fi
grep -Fq 'recovery journal contains an unexpected entry; preserving it: operator-note' \
    "$temporary_root/unexpected-entry.out"
[[ ! -s $TEST_SYSTEMCTL_LOG ]]
grep -Fxq 'new daemon' "$unexpected_entry_root/usr/bin/homekhelperd"
grep -Fxq 'keep this evidence' \
    "$unexpected_entry_root/var/tmp/$unexpected_entry_transaction/operator-note"
[[ -d $unexpected_entry_root/var/tmp/$unexpected_entry_transaction ]]

# A process-substitution mapfile can hide find's nonzero status. If directory discovery fails
# after returning partial output, recovery must stop before services or installation targets are
# touched instead of concluding that no transaction exists.
readonly find_discovery_root="$temporary_root/find-discovery-failure-root"
readonly find_discovery_transaction='homekhelper-installer-rollback.find-discovery'
mkdir -p -- "$find_discovery_root"
make_fixture "$find_discovery_root" "$find_discovery_transaction"
commands_before_find_discovery=$(wc -l < "$TEST_SYSTEMCTL_LOG")
if TEST_FIND_FAILURE_STAGE=discovery "$recovery_helper" --recover --root "$find_discovery_root" \
    > "$temporary_root/find-discovery-failure.out" 2>&1; then
    printf '%s\n' 'recovery ignored an incomplete rollback-directory scan' >&2
    exit 1
fi
grep -Fq 'could not completely inspect recovery state' "$temporary_root/find-discovery-failure.out"
[[ $(wc -l < "$TEST_SYSTEMCTL_LOG") == "$commands_before_find_discovery" ]]
grep -Fxq 'new daemon' "$find_discovery_root/usr/bin/homekhelperd"
[[ -d $find_discovery_root/var/tmp/$find_discovery_transaction ]]

# The same fail-closed rule applies when enumerating the journal before its eventual recursive
# removal; otherwise an I/O error could hide an unrelated file from the preservation check.
readonly find_journal_root="$temporary_root/find-journal-failure-root"
readonly find_journal_transaction='homekhelper-installer-rollback.find-journal'
mkdir -p -- "$find_journal_root"
make_fixture "$find_journal_root" "$find_journal_transaction"
commands_before_find_journal=$(wc -l < "$TEST_SYSTEMCTL_LOG")
if TEST_FIND_FAILURE_STAGE=journal "$recovery_helper" --recover --root "$find_journal_root" \
    > "$temporary_root/find-journal-failure.out" 2>&1; then
    printf '%s\n' 'recovery ignored an incomplete journal-entry scan' >&2
    exit 1
fi
grep -Fq 'could not completely inspect recovery state' "$temporary_root/find-journal-failure.out"
[[ $(wc -l < "$TEST_SYSTEMCTL_LOG") == "$commands_before_find_journal" ]]
grep -Fxq 'new daemon' "$find_journal_root/usr/bin/homekhelperd"
[[ -d $find_journal_root/var/tmp/$find_journal_transaction ]]

# Do not overwrite a binary that an operator changed after an interrupted update. Validate every
# live destination before stopping services or restoring any member of the transaction.
readonly modified_target_root="$temporary_root/modified-target-root"
readonly modified_target_transaction='homekhelper-installer-rollback.modified-target'
mkdir -p -- "$modified_target_root"
make_fixture "$modified_target_root" "$modified_target_transaction"
printf '%s\n' 'operator hotfix' > "$modified_target_root/usr/bin/homekhelperd"
commands_before_modified_target=$(wc -l < "$TEST_SYSTEMCTL_LOG")
if "$recovery_helper" --recover --root "$modified_target_root" \
    > "$temporary_root/modified-target.out" 2>&1; then
    printf '%s\n' 'recovery overwrote a changed installed binary' >&2
    exit 1
fi
grep -Fq 'leaving changed file untouched after interrupted install: usr/bin/homekhelperd' \
    "$temporary_root/modified-target.out"
[[ $(wc -l < "$TEST_SYSTEMCTL_LOG") == "$commands_before_modified_target" ]]
grep -Fxq 'operator hotfix' "$modified_target_root/usr/bin/homekhelperd"
[[ -d $modified_target_root/var/tmp/$modified_target_transaction ]]

# A previous recovery may have restored one member before being interrupted. Accept the saved
# digest at that path so the journal can be replayed idempotently.
readonly partially_restored_root="$temporary_root/partially-restored-root"
readonly partially_restored_transaction='homekhelper-installer-rollback.partially-restored'
mkdir -p -- "$partially_restored_root"
make_fixture "$partially_restored_root" "$partially_restored_transaction"
cp -a -- "$partially_restored_root/var/tmp/$partially_restored_transaction/_usr_bin_homekhelperd" \
    "$partially_restored_root/usr/bin/homekhelperd"
"$recovery_helper" --recover --root "$partially_restored_root" \
    > "$temporary_root/partially-restored.out"
grep -Fxq 'previous daemon' "$partially_restored_root/usr/bin/homekhelperd"
[[ ! -e $partially_restored_root/var/tmp/$partially_restored_transaction ]]

# An invalid container-root migration marker must be refused before stopping restored services.
readonly invalid_migration_root="$temporary_root/invalid-migration-root"
readonly invalid_migration_transaction='homekhelper-installer-rollback.invalid-migration'
mkdir -p -- "$invalid_migration_root"
make_fixture "$invalid_migration_root" "$invalid_migration_transaction"
readonly invalid_migration_marker="$invalid_migration_root/var/lib/homekhelper-privileged/container-root-migration-v1.pending"
mkdir -p -- "$(dirname -- "$invalid_migration_marker")"
printf '%s\n' 'invalid marker' > "$invalid_migration_marker"
chmod 0600 "$invalid_migration_marker"
commands_before_invalid_migration=$(wc -l < "$TEST_SYSTEMCTL_LOG")
if "$recovery_helper" --recover --root "$invalid_migration_root" \
    > "$temporary_root/invalid-migration.out" 2>&1; then
    printf '%s\n' 'recovery accepted an invalid container-root migration marker' >&2
    exit 1
fi
grep -Fq 'container-root migration marker is invalid' "$temporary_root/invalid-migration.out"
[[ $(wc -l < "$TEST_SYSTEMCTL_LOG") == "$commands_before_invalid_migration" ]]
grep -Fxq 'new daemon' "$invalid_migration_root/usr/bin/homekhelperd"
[[ -d $invalid_migration_root/var/tmp/$invalid_migration_transaction ]]

# A journal-less snapshot is ambiguous; recovery preserves it for manual inspection.
readonly ambiguous_root="$temporary_root/ambiguous-root"
readonly ambiguous_directory="$ambiguous_root/var/tmp/homekhelper-installer-rollback.ambiguous"
mkdir -p -- "$ambiguous_directory"
chmod 0700 "$ambiguous_directory"
printf '%s\n' 'valuable snapshot' > "$ambiguous_directory/_usr_bin_homekhelperd"
if "$recovery_helper" --recover --root "$ambiguous_root" > /dev/null 2>&1; then
    printf '%s\n' 'recovery accepted a snapshot with no manifest' >&2
    exit 1
fi
test -f "$ambiguous_directory/_usr_bin_homekhelperd"

# A pre-publication staging snapshot cannot correspond to changed install targets. Recovery
# safely removes this private staging directory instead of blocking every later install.
readonly staging_root="$temporary_root/staging-root"
readonly staging_directory="$staging_root/var/tmp/.homekhelper-installer-staging.fixture01"
mkdir -p -- "$staging_root/usr/bin" "$staging_directory"
chmod 0700 "$staging_directory"
printf '%s\n' 'current daemon remains untouched' > "$staging_root/usr/bin/homekhelperd"
printf '%s\n' 'partial snapshot bytes' > "$staging_directory/_usr_bin_homekhelperd"
: > "$staging_directory/manifest.tmp"
"$recovery_helper" --recover --root "$staging_root" > "$temporary_root/staging-recovery.out"
[[ ! -e $staging_directory ]]
grep -Fxq 'current daemon remains untouched' "$staging_root/usr/bin/homekhelperd"
grep -Fq 'HomeKhelper installer recovery: discarded 1 incomplete, unpublished installer staging directory.' \
    "$temporary_root/staging-recovery.out"

readonly staging_conflict_root="$temporary_root/staging-conflict-root"
readonly staging_conflict_directory="$staging_conflict_root/var/tmp/.homekhelper-installer-staging.fixture02"
mkdir -p -- "$staging_conflict_directory"
chmod 0700 "$staging_conflict_directory"
printf '%s\n' 'preserve operator evidence' > "$staging_conflict_directory/operator-note"
if "$recovery_helper" --recover --root "$staging_conflict_root" \
    > "$temporary_root/staging-conflict.out" 2>&1; then
    printf '%s\n' 'recovery deleted unexpected data from an incomplete installer staging directory' >&2
    exit 1
fi
grep -Fq 'incomplete installer staging directory contains an unexpected entry; preserving it: operator-note' \
    "$temporary_root/staging-conflict.out"
grep -Fxq 'preserve operator evidence' "$staging_conflict_directory/operator-note"

# Interrupted-install evidence must be reported before an inventory mismatch caused by a partial
# binary replacement, so the diagnostic directs the operator to recovery.
readonly pending_diagnostics_root="$temporary_root/pending-diagnostics-root"
readonly pending_diagnostics_directory="$pending_diagnostics_root/var/tmp/homekhelper-installer-rollback.partial"
mkdir -p -- "$pending_diagnostics_root/usr/bin" "$pending_diagnostics_directory"
printf '%s\n' 'partially replaced daemon' > "$pending_diagnostics_root/usr/bin/homekhelperd"
if HOMEKHELPER_DIAGNOSTICS_ROOT="$pending_diagnostics_root" \
    "$repository_root/tools/installed_diagnostics.sh" \
    > "$temporary_root/pending-diagnostics.out" 2>&1; then
    printf '%s\n' 'diagnostics ignored an interrupted transaction' >&2
    exit 1
fi
grep -Fq 'an interrupted install snapshot exists' "$temporary_root/pending-diagnostics.out"

# A service that starts but fails its health gate keeps its snapshot for another recovery attempt.
readonly unhealthy_root="$temporary_root/unhealthy-root"
readonly unhealthy_transaction='homekhelper-installer-rollback.unhealthy'
mkdir -p -- "$unhealthy_root"
make_fixture "$unhealthy_root" "$unhealthy_transaction"
if TEST_HEALTH='{"status":"unavailable"}' "$recovery_helper" --recover \
    --root "$unhealthy_root" > "$temporary_root/unhealthy.out" 2>&1; then
    printf '%s\n' 'recovery accepted an unhealthy restored daemon' >&2
    exit 1
fi
grep -Fq 'restored daemon health endpoint returned a non-ok response: {"status":"unavailable"}' \
    "$temporary_root/unhealthy.out"
grep -Fxq 'previous daemon' "$unhealthy_root/usr/bin/homekhelperd"
[[ -d $unhealthy_root/var/tmp/$unhealthy_transaction ]]

# Do not discover or delete rollback journals through a symlinked parent directory.
readonly symlink_var_root="$temporary_root/symlink-var-root"
readonly symlink_var_external="$temporary_root/symlink-var-external"
mkdir -p -- "$symlink_var_root" "$symlink_var_external/var/tmp/homekhelper-installer-rollback.external"
chmod 0700 "$symlink_var_external/var/tmp/homekhelper-installer-rollback.external"
printf '%s\n' 'valuable external recovery evidence' \
    > "$symlink_var_external/var/tmp/homekhelper-installer-rollback.external/manifest.tmp"
ln -s "$symlink_var_external/var" "$symlink_var_root/var"
if "$recovery_helper" --recover --root "$symlink_var_root" \
    > "$temporary_root/symlink-var.out" 2>&1; then
    printf '%s\n' 'recovery followed a symlinked var directory outside the installation root' >&2
    exit 1
fi
grep -Fq 'recovery path contains a symbolic-link directory: var' "$temporary_root/symlink-var.out"
grep -Fxq 'valuable external recovery evidence' \
    "$symlink_var_external/var/tmp/homekhelper-installer-rollback.external/manifest.tmp"

# A journal that names a normal allowlisted target must also refuse a symlinked target parent.
readonly symlink_target_root="$temporary_root/symlink-target-root"
readonly symlink_target_external="$temporary_root/symlink-target-external"
readonly symlink_target_transaction='homekhelper-installer-rollback.symlink-target'
mkdir -p -- "$symlink_target_root" "$symlink_target_external"
make_fixture "$symlink_target_root" "$symlink_target_transaction"
mv -- "$symlink_target_root/usr" "$symlink_target_external/usr"
ln -s "$symlink_target_external/usr" "$symlink_target_root/usr"
if "$recovery_helper" --recover --root "$symlink_target_root" \
    > "$temporary_root/symlink-target.out" 2>&1; then
    printf '%s\n' 'recovery restored a target through a symlinked parent directory' >&2
    exit 1
fi
grep -Fq 'install target parent is unavailable or unsafe: usr/bin/homekhelperd' \
    "$temporary_root/symlink-target.out"
grep -Fxq 'new daemon' "$symlink_target_external/usr/bin/homekhelperd"
[[ -d $symlink_target_root/var/tmp/$symlink_target_transaction ]]

printf '%s\n' 'interrupted install restoration, permissions, service state and fail-closed conflict handling passed in temporary roots.'
