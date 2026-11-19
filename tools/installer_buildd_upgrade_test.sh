#!/usr/bin/env bash
# Verify installer capture and same-UUID resume for active oneshot generation workers.
set -Eeuo pipefail

readonly repository_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly installer_script="$repository_root/packaging/install-debian.sh"
readonly temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-buildd-upgrade.XXXXXXXX")
readonly stub_bin="$temporary_root/bin"
trap 'rm -rf -- "$temporary_root"' EXIT
mkdir -p -- "$stub_bin"

cat > "$stub_bin/systemctl" <<'STUB'
#!/usr/bin/env bash
case "${1:-}" in
    list-units) cat "$TEST_SYSTEMCTL_UNITS" ;;
    start) printf '%s\n' "$*" >> "$TEST_SYSTEMCTL_LOG" ;;
    show) printf '%s\n' loaded ;;
    stop) printf '%s\n' "$*" >> "$TEST_SYSTEMCTL_LOG" ;;
    *) printf 'unexpected systemctl call: %s\n' "$*" >&2; exit 2 ;;
esac
STUB
chmod 0755 "$stub_bin/systemctl"
export PATH="$stub_bin:$PATH"
export TEST_SYSTEMCTL_UNITS="$temporary_root/units"
export TEST_SYSTEMCTL_LOG="$temporary_root/systemctl.log"

cat > "$TEST_SYSTEMCTL_UNITS" <<'UNITS'
homekhelper-buildd@11111111-2222-4333-8444-555555555555.service loaded active running Job A
homekhelper-buildd@aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.service loaded activating start Job B
homekhelper-buildd@00000000-0000-4000-8000-000000000000.service loaded inactive dead Job C
homekhelper-buildd@not-a-uuid.service loaded active running Invalid
homekhelper-buildd@11111111-2222-4333-8444-555555555555.service loaded active running Duplicate
UNITS

capture_function=$(sed -n '/^capture_active_buildd_units() {$/,/^}$/p' "$installer_script")
resume_function=$(sed -n '/^resume_buildd_units() {$/,/^}$/p' "$installer_script")
stop_function=$(sed -n '/^stop_transaction_units() {$/,/^}$/p' "$installer_script")
[[ -n $capture_function && -n $resume_function && -n $stop_function ]] \
    || { printf '%s\n' 'installer buildd lifecycle functions are missing' >&2; exit 1; }
eval "$capture_function"
eval "$resume_function"
eval "$stop_function"

state_units=(homekhelper-privileged.service homekhelperd.service homekhelper-builder.service)
buildd_units=()
declare -A active_before=()
capture_active_buildd_units
expected_units=(
    homekhelper-buildd@11111111-2222-4333-8444-555555555555.service
    homekhelper-buildd@aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.service
)
[[ ${#buildd_units[@]} == ${#expected_units[@]} ]] \
    || { printf '%s\n' 'installer captured inactive, malformed or duplicate buildd instances' >&2; exit 1; }
for index in "${!expected_units[@]}"; do
    [[ ${buildd_units[$index]} == "${expected_units[$index]}" ]] \
        || { printf '%s\n' 'installer did not preserve the active buildd UUID' >&2; exit 1; }
    [[ ${state_units[$((index + 3))]} == "${expected_units[$index]}" ]] \
        || { printf '%s\n' 'installer omitted an active buildd UUID from recovery state' >&2; exit 1; }
    [[ ${active_before[${expected_units[$index]}]} == true ]] \
        || { printf '%s\n' 'installer failed to preserve an activating buildd as active' >&2; exit 1; }
done

: > "$TEST_SYSTEMCTL_LOG"
resume_buildd_units
stop_transaction_units homekhelperd.service "${buildd_units[@]}"
grep -Fxq 'start --no-block homekhelper-buildd@11111111-2222-4333-8444-555555555555.service' \
    "$TEST_SYSTEMCTL_LOG"
grep -Fxq 'start --no-block homekhelper-buildd@aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.service' \
    "$TEST_SYSTEMCTL_LOG"
grep -Fxq 'stop homekhelper-buildd@11111111-2222-4333-8444-555555555555.service' \
    "$TEST_SYSTEMCTL_LOG"
grep -Fxq 'stop homekhelper-buildd@aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.service' \
    "$TEST_SYSTEMCTL_LOG"

capture_line=$(grep -nF 'capture_active_buildd_units' "$installer_script" | tail -n1 | cut -d: -f1)
manifest_line=$(grep -nF 'mv -f -- "$manifest_temporary" "$rollback_staging_directory/manifest"' \
    "$installer_script" | cut -d: -f1)
publish_line=$(grep -nF 'mv -T -- "$rollback_staging_directory" "$rollback_directory"' \
    "$installer_script" | cut -d: -f1)
stop_line=$(grep -nF 'stop_transaction_units homekhelperd.service "${buildd_units[@]}"' \
    "$installer_script" | cut -d: -f1)
resume_line=$(grep -nF 'resume_buildd_units' "$installer_script" | tail -n1 | cut -d: -f1)
commit_line=$(grep -nF 'transaction_committed=true' "$installer_script" | tail -n1 | cut -d: -f1)
(( capture_line < manifest_line && manifest_line < publish_line && publish_line < stop_line \
    && stop_line < resume_line && resume_line < commit_line )) \
    || { printf '%s\n' 'buildd instances are not journaled/stopped/resumed in transaction order' >&2; exit 1; }

printf '%s\n' 'active buildd UUID capture, stop and same-instance no-block resume passed.'
