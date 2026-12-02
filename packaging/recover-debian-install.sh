#!/usr/bin/env bash
# Replay the last installer snapshot left behind by a power loss or forced termination.
set -Eeuo pipefail
umask 077

fail() { printf 'HomeKhelper installer recovery: %s\n' "$1" >&2; exit 1; }

health_helper=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/installer-health.sh
[[ -f $health_helper && ! -L $health_helper ]] \
    || fail 'bounded daemon health probe is missing beside the recovery helper'
# shellcheck source=packaging/installer-health.sh
source "$health_helper"

root_directory=/
lock_already_held=false
boot_recovery=false
skip_if_locked=false
while (($#)); do
    case "$1" in
        --root)
            (($# >= 2)) || fail '--root requires a directory'
            root_directory=$2
            shift 2
            ;;
        --recover)
            shift
            ;;
        --boot-recover)
            boot_recovery=true
            shift
            ;;
        --skip-if-locked)
            skip_if_locked=true
            shift
            ;;
        --lock-held)
            lock_already_held=true
            shift
            ;;
        --help)
            printf 'Usage: recover-debian-install.sh [--recover] [--boot-recover] [--skip-if-locked] [--root FIXTURE_ROOT]\n'
            exit 0
            ;;
        *) fail "unknown argument: $1" ;;
    esac
done

if [[ $skip_if_locked == true && $boot_recovery != true ]]; then
    fail '--skip-if-locked requires --boot-recover'
fi
if [[ $boot_recovery == true && $lock_already_held == true ]]; then
    fail '--boot-recover cannot be combined with --lock-held'
fi

[[ -d $root_directory && ! -L $root_directory ]] || fail 'root must be a real directory'
root_directory=$(cd -- "$root_directory" && pwd -P)
[[ $root_directory != / || $EUID -eq 0 ]] || fail 'system recovery must run as root'

rooted_path() {
    local relative=${1#/}
    if [[ $root_directory == / ]]; then
        printf '/%s' "$relative"
    else
        printf '%s/%s' "$root_directory" "$relative"
    fi
}

capture_find_results() {
    local array_name=$1
    shift
    local result_file
    local -n results_ref=$array_name

    result_file=$(mktemp "$lock_directory/find-results.XXXXXXXX") \
        || fail 'could not create a private recovery discovery file'
    if ! find "$@" > "$result_file"; then
        rm -f -- "$result_file"
        fail 'could not completely inspect recovery state; preserving all pending data'
    fi
    mapfile -d '' -t results_ref < "$result_file"
    rm -f -- "$result_file"
}

# The journal contains only allowlisted relative targets, but every parent component still needs
# to remain inside the selected installation root. Checking only the final directory misses an
# earlier symlink (for example ROOT/var -> another volume), which can redirect both discovery and
# recovery writes outside the root supplied by the operator.
ensure_real_directory_chain() {
    local directory=$1 relative component current
    local -a components=()
    if [[ $root_directory == / ]]; then
        [[ $directory == /* ]] || fail 'recovery path is outside the installation root'
        relative=${directory#/}
    else
        [[ $directory == "$root_directory"/* ]] \
            || fail 'recovery path is outside the installation root'
        relative=${directory#"$root_directory"/}
    fi
    current=$root_directory
    IFS=/ read -r -a components <<< "$relative"
    for component in "${components[@]}"; do
        [[ -n $component && $component != . && $component != .. ]] \
            || fail 'recovery path contains an invalid directory component'
        current="$current/$component"
        [[ ! -L $current ]] || fail "recovery path contains a symbolic-link directory: $component"
        if [[ -e $current ]]; then
            [[ -d $current ]] || fail "recovery path component is not a directory: $component"
        fi
    done
}

lock_directory=$(rooted_path run/homekhelper-installer)
if [[ $lock_already_held != true ]]; then
    command -v flock >/dev/null 2>&1 || fail 'flock is required to serialize installer recovery'
    ensure_real_directory_chain "$lock_directory"
    lock_parent=$(rooted_path run)
    [[ ! -L $lock_parent ]] || fail 'recovery lock parent must not be a symbolic link'
    [[ ! -L $lock_directory ]] || fail 'recovery lock directory must not be a symbolic link'
    if [[ ! -e $lock_parent ]]; then
        mkdir -m 0755 -- "$lock_parent"
    fi
    if [[ ! -e $lock_directory ]]; then
        mkdir -m 0700 -- "$lock_directory"
    fi
    [[ -d $lock_directory && ! -L $lock_directory ]] \
        || fail 'recovery lock directory is not a real directory'
    lock_owner=$(stat -c '%u' "$lock_directory" 2>/dev/null || stat -f '%u' "$lock_directory")
    lock_mode=$(stat -c '%a' "$lock_directory" 2>/dev/null || stat -f '%Lp' "$lock_directory")
    [[ $lock_owner == "$EUID" && $lock_mode == 700 ]] \
        || fail 'recovery lock directory must be caller-owned with mode 0700'
    lock_path="$lock_directory/installer.lock"
    [[ ! -e $lock_path && ! -L $lock_path ]] \
        || [[ -f $lock_path && ! -L $lock_path ]] \
        || fail 'recovery lock path is not a regular file'
    exec {recovery_lock_fd}> "$lock_path"
    chmod 0600 "$lock_path"
    if [[ $boot_recovery == true ]]; then
        # The boot oneshot can also be pulled in by a daemon restart during the first install.
        # In that case the installer owns the lock and is responsible for commit/rollback; skip
        # its own transaction instead of deadlocking the systemd job that the installer awaits.
        if [[ $skip_if_locked == true ]]; then
            if flock --nonblock "$recovery_lock_fd"; then
                :
            else
                lock_status=$?
                [[ $lock_status == 1 ]] \
                    || fail 'could not acquire the installer lock for boot recovery'
                printf '%s\n' 'HomeKhelper boot recovery deferred while an installer transaction owns the lock.'
                exit 0
            fi
        else
            flock "$recovery_lock_fd" \
                || fail 'could not acquire the installer lock for boot recovery'
        fi
    else
        flock --nonblock "$recovery_lock_fd" \
            || fail 'another HomeKhelper install or recovery transaction is already running'
    fi
elif [[ $root_directory != / || $EUID -ne 0 ]]; then
    fail '--lock-held is reserved for the root system installer'
fi
rollback_parent=$(rooted_path var/tmp)
ensure_real_directory_chain "$rollback_parent"
[[ -d $rollback_parent && ! -L $rollback_parent ]] || exit 0
# A staging directory is created before any install target changes. The installer promotes it
# atomically to `homekhelper-installer-rollback.*` only after the complete journal is durable.
# Therefore an interrupted staging directory is safe to discard, while an incomplete published
# rollback directory remains ambiguous and is preserved below.
capture_find_results staging_directories "$rollback_parent" -mindepth 1 -maxdepth 1 \
    -type d -name '.homekhelper-installer-staging.*' -print0
discarded_staging_count=0
for staging in "${staging_directories[@]}"; do
    staging_name=${staging##*/}
    [[ $staging_name =~ ^\.homekhelper-installer-staging\.[A-Za-z0-9]+$ ]] \
        || fail 'installer staging directory has an invalid name; preserving it'
    staging_owner=$(stat -c '%u' "$staging" 2>/dev/null || stat -f '%u' "$staging")
    staging_mode=$(stat -c '%a' "$staging" 2>/dev/null || stat -f '%Lp' "$staging")
    [[ $staging_owner == "$EUID" && $staging_mode == 700 && ! -L $staging ]] \
        || fail 'incomplete installer staging directory is not caller-owned and private'
    capture_find_results staging_entries "$staging" -mindepth 1 -maxdepth 1 -printf '%f\0'
    for entry in "${staging_entries[@]}"; do
        case "$entry" in
            manifest.tmp|manifest|\
            _usr_bin_homekhelperd|_usr_bin_homekhelper-privileged|\
            _usr_bin_homekhelper-webdav|_usr_bin_homekhelper-generation-resolver|\
            _usr_bin_homekhelper-buildd|_usr_bin_homekhelper-wasm-component-worker|\
            _usr_bin_homectl|_usr_bin_corec|_usr_bin_homekhelper-diagnostics|\
            _usr_lib_homekhelper_installed-artifacts.sha256|\
            _usr_lib_homekhelper_recover-debian-install.sh|\
            _usr_lib_homekhelper_installer-health.sh|\
            _etc_systemd_system_homekhelperd.service|\
            _etc_systemd_system_homekhelper-privileged.service|\
            _etc_systemd_system_homekhelper-webdav.service|\
            _etc_systemd_system_homekhelper-buildd@.service|\
            _etc_systemd_system_homekhelper-builder.service|\
            _etc_systemd_system_homekhelper-installer-recovery.service|\
            _etc_systemd_system_homekhelper-openvpn@.service|\
            _etc_systemd_system_homekhelper-openvpn-client@.service|\
            _etc_systemd_system_homekhelper-luks-boot@.service|\
            _etc_systemd_system_mnt-homekhelper-storage.mount|\
            _etc_systemd_system_homekhelper-wasm-component-worker.service|\
            _etc_systemd_system_homekhelper-wasm-component-worker.socket) ;;
            *) fail "incomplete installer staging directory contains an unexpected entry; preserving it: $entry" ;;
        esac
        [[ -f $staging/$entry && ! -L $staging/$entry ]] \
            || fail "incomplete installer staging entry is not a regular file; preserving it: $entry"
    done
    for entry in "${staging_entries[@]}"; do rm -- "$staging/$entry"; done
    rmdir -- "$staging" || fail 'could not remove incomplete installer staging directory'
    discarded_staging_count=$((discarded_staging_count + 1))
done
if ((discarded_staging_count > 0)); then
    if ((discarded_staging_count == 1)); then staging_suffix=y; else staging_suffix=ies; fi
    printf 'HomeKhelper installer recovery: discarded %d incomplete, unpublished installer staging director%s.\n' \
        "$discarded_staging_count" "$staging_suffix"
    sync -f "$rollback_parent" || fail 'could not flush removal of incomplete installer staging'
fi
capture_find_results pending_directories "$rollback_parent" -mindepth 1 -maxdepth 1 \
    -type d -name 'homekhelper-installer-rollback.*' -print0
if ((${#pending_directories[@]} == 0)); then
    migration_marker=$(rooted_path var/lib/homekhelper-privileged/container-root-migration-v1.pending)
    ensure_real_directory_chain "$(dirname -- "$migration_marker")"
    if [[ -e $migration_marker || -L $migration_marker ]]; then
        [[ -f $migration_marker && ! -L $migration_marker ]] \
            || fail 'container-root migration marker is unsafe; preserve both state paths for manual recovery'
        marker_owner=$(stat -c '%u' "$migration_marker" 2>/dev/null || stat -f '%u' "$migration_marker")
        marker_mode=$(stat -c '%a' "$migration_marker" 2>/dev/null || stat -f '%Lp' "$migration_marker")
        [[ $marker_owner == "$EUID" && $marker_mode == 600 \
            && $(cat -- "$migration_marker") == homekhelper-container-root-migration-v1 ]] \
            || fail 'container-root migration marker is invalid; preserve both state paths for manual recovery'
        legacy_container=$(rooted_path var/lib/homekhelper/privileged-containers)
        new_container=$(rooted_path var/lib/homekhelper-privileged/containers)
        if [[ -e $legacy_container || -L $legacy_container ]]; then
            [[ ! -L $legacy_container && -d $legacy_container \
                && ! -e $new_container && ! -L $new_container ]] \
                || fail 'container-root migration paths are ambiguous; preserve both for manual recovery'
        else
            [[ -d $new_container && ! -L $new_container ]] \
                || fail 'committed container-root migration has no safe destination; preserve state for manual recovery'
            new_owner=$(stat -c '%u' "$new_container" 2>/dev/null || stat -f '%u' "$new_container")
            new_mode=$(stat -c '%a' "$new_container" 2>/dev/null || stat -f '%Lp' "$new_container")
            [[ $new_owner == 0 && $new_mode == 700 ]] \
                || fail 'committed container root is not root:root mode 0700; preserve it for manual recovery'
        fi
        # No rollback snapshot means the upgrade committed (or the move had not begun). Retain
        # whichever valid path contains the data and clear only the private transaction marker.
        rm -f -- "$migration_marker"
        sync -f "$(dirname -- "$migration_marker")"
    fi
    exit 0
fi
# The installer does not modify targets until the complete manifest is atomically renamed into
# place. An empty directory or a lone manifest.tmp is therefore safe to discard. Any snapshot
# without a manifest is ambiguous (including older installer versions), so preserve it for review.
for directory in "${pending_directories[@]}"; do
    if [[ ! -e $directory/manifest && ! -L $directory/manifest ]]; then
        directory_owner=$(stat -c '%u' "$directory" 2>/dev/null || stat -f '%u' "$directory")
        directory_mode=$(stat -c '%a' "$directory" 2>/dev/null || stat -f '%Lp' "$directory")
        [[ $directory_owner == "$EUID" && $directory_mode == 700 ]] \
            || fail 'incomplete recovery staging directory is not caller-owned and private'
        unexpected=$(find "$directory" -mindepth 1 -maxdepth 1 ! -name manifest.tmp -print -quit)
        [[ -z $unexpected ]] \
            || fail 'snapshot files exist without a complete manifest; preserving them for manual recovery'
        rm -f -- "$directory/manifest.tmp"
        rmdir -- "$directory" || fail 'cannot remove an incomplete recovery staging directory'
    fi
done
capture_find_results pending_directories "$rollback_parent" -mindepth 1 -maxdepth 1 \
    -type d -name 'homekhelper-installer-rollback.*' -print0
((${#pending_directories[@]} == 0)) && exit 0
((${#pending_directories[@]} == 1)) \
    || fail 'multiple unfinished transactions exist; preserve them and recover manually'

pending=${pending_directories[0]}
[[ ! -L $pending && -d $pending ]] || fail 'recovery directory is not a real directory'
pending_owner=$(stat -c '%u' "$pending" 2>/dev/null || stat -f '%u' "$pending")
pending_mode=$(stat -c '%a' "$pending" 2>/dev/null || stat -f '%Lp' "$pending")
[[ $pending_owner == "$EUID" && $pending_mode == 700 ]] \
    || fail 'recovery directory must be caller-owned with mode 0700'
manifest="$pending/manifest"
[[ -f $manifest && ! -L $manifest ]] \
    || fail 'unfinished transaction has no complete recovery manifest; no files were changed by recovery'

declare -a target_paths=() target_presence=() target_source_hashes=() target_backup_hashes=()
declare -a service_names=() service_active_states=() service_enable_states=()
declare -A seen_targets=() seen_services=()
format_seen=false
format_version=''
ready_seen=false
while IFS=' ' read -r record field_a field_b field_c field_d extra; do
    [[ -z ${extra:-} ]] || fail 'recovery manifest contains extra fields'
    case "$record" in
        format)
            [[ $format_seen == false \
                && ( $field_a == homekhelper-installer-recovery-v1 \
                    || $field_a == homekhelper-installer-recovery-v2 ) \
                && -z ${field_b:-}${field_c:-}${field_d:-} ]] || fail 'recovery manifest format is invalid'
            format_version=$field_a
            format_seen=true
            ;;
        file)
            [[ $format_seen == true && $ready_seen == false ]] || fail 'file entry is out of order'
            relative_path=$field_a
            presence=$field_b
            source_hash=$field_c
            backup_hash=$field_d
            case "$relative_path" in
                usr/bin/homekhelperd|usr/bin/homekhelper-privileged|usr/bin/homekhelper-webdav|\
                usr/bin/homekhelper-generation-resolver|usr/bin/homekhelper-buildd|\
                usr/bin/homekhelper-wasm-component-worker|usr/bin/homectl|usr/bin/corec|\
                usr/bin/homekhelper-diagnostics|\
                usr/lib/homekhelper/installed-artifacts.sha256|\
                etc/systemd/system/homekhelperd.service|\
                etc/systemd/system/homekhelper-privileged.service|\
                etc/systemd/system/homekhelper-webdav.service|\
                etc/systemd/system/homekhelper-buildd@.service|\
                etc/systemd/system/homekhelper-builder.service|\
                etc/systemd/system/homekhelper-installer-recovery.service|\
                etc/systemd/system/homekhelper-openvpn@.service|\
                etc/systemd/system/homekhelper-openvpn-client@.service|\
                etc/systemd/system/homekhelper-luks-boot@.service|\
                etc/systemd/system/mnt-homekhelper-storage.mount|\
                etc/systemd/system/homekhelper-wasm-component-worker.service|\
                etc/systemd/system/homekhelper-wasm-component-worker.socket|\
                usr/lib/homekhelper/recover-debian-install.sh|\
                usr/lib/homekhelper/installer-health.sh) ;;
                *) fail "recovery manifest contains an unmanaged path: $relative_path" ;;
            esac
            [[ -z ${seen_targets[$relative_path]+x} ]] || fail 'recovery manifest contains a duplicate path'
            [[ $presence == present || $presence == absent ]] || fail 'recovery file state is invalid'
            [[ $source_hash =~ ^[0-9a-f]{64}$ ]] || fail 'recovery source digest is invalid'
            if [[ $presence == present ]]; then
                [[ $backup_hash =~ ^[0-9a-f]{64}$ ]] || fail 'recovery snapshot digest is invalid'
            else
                [[ $backup_hash == - ]] || fail 'absent recovery target must not name a backup digest'
            fi
            seen_targets[$relative_path]=1
            target_paths+=("$relative_path")
            target_presence+=("$presence")
            target_source_hashes+=("$source_hash")
            target_backup_hashes+=("$backup_hash")
            ;;
        service)
            [[ $format_seen == true && $ready_seen == false ]] || fail 'service entry is out of order'
            unit=$field_a
            active=$field_b
            enabled=$field_c
            [[ -z ${field_d:-} ]] || fail 'service entry has extra fields'
            case "$unit" in
                homekhelper-privileged.service|homekhelperd.service|homekhelper-builder.service|\
                homekhelper-installer-recovery.service|\
                homekhelper-wasm-component-worker.service|homekhelper-wasm-component-worker.socket) ;;
                homekhelper-buildd@*.service)
                    buildd_request_id=${unit#homekhelper-buildd@}
                    buildd_request_id=${buildd_request_id%.service}
                    [[ $buildd_request_id =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] \
                        || fail "recovery manifest contains an invalid buildd request unit: $unit"
                    ;;
                homekhelper-luks-boot@*.service)
                    luks_boot_id=${unit#homekhelper-luks-boot@}
                    luks_boot_id=${luks_boot_id%.service}
                    [[ $luks_boot_id =~ ^[a-z][a-z0-9-]{0,31}$ ]] \
                        || fail "recovery manifest contains an invalid LUKS boot unit: $unit"
                    ;;
                *) fail "recovery manifest contains an unmanaged unit: $unit" ;;
            esac
            [[ -z ${seen_services[$unit]+x} ]] || fail 'recovery manifest contains a duplicate unit'
            [[ $active == active || $active == inactive ]] || fail 'recovery service state is invalid'
            case "$enabled" in
                enabled|enabled-runtime|disabled|static|indirect|generated|transient|\
                masked|masked-runtime|linked|linked-runtime|alias|not-found) ;;
                *) fail 'recovery enablement state is invalid' ;;
            esac
            seen_services[$unit]=1
            service_names+=("$unit")
            service_active_states+=("$active")
            service_enable_states+=("$enabled")
            ;;
        ready)
            [[ $format_seen == true && $ready_seen == false \
                && -z ${field_a:-}${field_b:-}${field_c:-}${field_d:-} ]] \
                || fail 'recovery manifest completion marker is invalid'
            ready_seen=true
            ;;
        *) fail 'recovery manifest has an unknown record' ;;
    esac
done < "$manifest"
[[ $format_seen == true && $ready_seen == true && ${#target_paths[@]} -gt 0 ]] \
    || fail 'recovery manifest is incomplete'
required_targets=(usr/bin/homekhelperd usr/bin/homekhelper-privileged \
    etc/systemd/system/homekhelperd.service \
    etc/systemd/system/homekhelper-privileged.service \
    usr/lib/homekhelper/recover-debian-install.sh)
if [[ $format_version == homekhelper-installer-recovery-v2 ]]; then
    required_targets+=(etc/systemd/system/homekhelper-luks-boot@.service)
fi
for required_target in "${required_targets[@]}"; do
    [[ -n ${seen_targets[$required_target]+x} ]] \
        || fail "recovery manifest omits a mandatory target: $required_target"
done
for required_unit in homekhelperd.service homekhelper-privileged.service; do
    [[ -n ${seen_services[$required_unit]+x} ]] \
        || fail "recovery manifest omits a mandatory service: $required_unit"
done

# Recovery removes the whole private journal after a successful replay. Reject unrelated entries
# before stopping anything, so a partially written journal or operator-added file is preserved
# for inspection instead of being silently deleted by the final rm -rf.
declare -A expected_recovery_entries=([manifest]=1)
for index in "${!target_paths[@]}"; do
    if [[ ${target_presence[$index]} == present ]]; then
        relative_path=${target_paths[$index]}
        key=_${relative_path//\//_}
        expected_recovery_entries[$key]=1
    fi
done
capture_find_results pending_entries "$pending" -mindepth 1 -maxdepth 1 -printf '%f\0'
for entry in "${pending_entries[@]}"; do
    [[ -n ${expected_recovery_entries[$entry]+x} ]] \
        || fail "recovery journal contains an unexpected entry; preserving it: $entry"
    [[ -f $pending/$entry && ! -L $pending/$entry ]] \
        || fail "recovery journal entry is not a regular file; preserving it: $entry"
done
for entry in "${!expected_recovery_entries[@]}"; do
    [[ -f $pending/$entry && ! -L $pending/$entry ]] \
        || fail "recovery journal entry is missing or unsafe: $entry"
done

for relative_path in "${target_paths[@]}"; do
    IFS=/ read -r -a path_components <<< "$relative_path"
    parent=$root_directory
    for ((component_index = 0; component_index < ${#path_components[@]} - 1; component_index++)); do
        parent="${parent%/}/${path_components[$component_index]}"
        [[ -d $parent && ! -L $parent ]] \
            || fail "install target parent is unavailable or unsafe: $relative_path"
    done
    path=$(rooted_path "$relative_path")
    [[ ! -L $path ]] || fail "install target became a symbolic link: $relative_path"
done

# Validate every saved byte and every originally absent destination before stopping a service or
# restoring anything. A malformed/partial snapshot must never produce a half-replayed rollback.
for index in "${!target_paths[@]}"; do
    relative_path=${target_paths[$index]}
    path=$(rooted_path "$relative_path")
    key=_${relative_path//\//_}
    if [[ ${target_presence[$index]} == present ]]; then
        snapshot="$pending/$key"
        [[ -f $snapshot && ! -L $snapshot ]] || fail "recovery snapshot is missing: $relative_path"
        actual_hash=$(sha256sum -- "$snapshot" | cut -d' ' -f1)
        [[ $actual_hash == "${target_backup_hashes[$index]}" ]] \
            || fail "recovery snapshot digest mismatch: $relative_path"
        if [[ -e $path ]]; then
            [[ -f $path && ! -L $path ]] \
                || fail "leaving non-regular install target untouched after interrupted install: $relative_path"
            current_hash=$(sha256sum -- "$path" | cut -d' ' -f1)
            [[ $current_hash == "${target_source_hashes[$index]}" \
                || $current_hash == "${target_backup_hashes[$index]}" ]] \
                || fail "leaving changed file untouched after interrupted install: $relative_path"
        fi
    elif [[ -e $path ]]; then
        current_hash=$(sha256sum -- "$path" | cut -d' ' -f1)
        [[ $current_hash == "${target_source_hashes[$index]}" ]] \
            || fail "leaving changed file untouched after interrupted install: $relative_path"
    fi
done

# Validate the separate container-root migration journal before stopping any service. A malformed
# journal must not leave a healthy installation stopped when recovery refuses to proceed.
migration_marker=$(rooted_path var/lib/homekhelper-privileged/container-root-migration-v1.pending)
ensure_real_directory_chain "$(dirname -- "$migration_marker")"
if [[ -e $migration_marker || -L $migration_marker ]]; then
    [[ -f $migration_marker && ! -L $migration_marker ]] \
        || fail 'container-root migration marker is unsafe; preserve both state paths for manual recovery'
    marker_owner=$(stat -c '%u' "$migration_marker" 2>/dev/null || stat -f '%u' "$migration_marker")
    marker_mode=$(stat -c '%a' "$migration_marker" 2>/dev/null || stat -f '%Lp' "$migration_marker")
    [[ $marker_owner == "$EUID" && $marker_mode == 600 \
        && $(cat -- "$migration_marker") == homekhelper-container-root-migration-v1 ]] \
        || fail 'container-root migration marker is invalid; preserve both state paths for manual recovery'
    legacy_container=$(rooted_path var/lib/homekhelper/privileged-containers)
    new_container=$(rooted_path var/lib/homekhelper-privileged/containers)
    ensure_real_directory_chain "$(dirname -- "$legacy_container")"
    ensure_real_directory_chain "$(dirname -- "$new_container")"
    if [[ -e $legacy_container || -L $legacy_container ]]; then
        [[ ! -L $legacy_container && -d $legacy_container \
            && ! -e $new_container && ! -L $new_container ]] \
            || fail 'container-root migration paths are ambiguous; preserve both for manual recovery'
    else
        [[ -d $new_container && ! -L $new_container ]] \
            || fail 'migrated container root is missing; preserve state for manual recovery'
        new_owner=$(stat -c '%u' "$new_container" 2>/dev/null || stat -f '%u' "$new_container")
        new_mode=$(stat -c '%a' "$new_container" 2>/dev/null || stat -f '%Lp' "$new_container")
        [[ $new_owner == 0 && $new_mode == 700 ]] \
            || fail 'migrated container root is not root:root mode 0700; preserve state for manual recovery'
    fi
fi

command -v systemctl >/dev/null 2>&1 || fail 'systemctl is required to restore captured service state'
if [[ $boot_recovery == true ]]; then
    # The boot oneshot is ordered before the daemon/helper units. Refuse to rewrite executable
    # files if an operator started it manually after those services were already running.
    for unit in "${service_names[@]}"; do
        [[ $unit == homekhelper-installer-recovery.service ]] && continue
        active_state=$(systemctl show --property=ActiveState --value "$unit") \
            || fail "cannot inspect $unit before boot recovery; snapshot preserved"
        case "$active_state" in
            inactive|failed|not-found) ;;
            *) fail "$unit is already active during boot recovery; snapshot preserved" ;;
        esac
    done
else
    for ((index = ${#service_names[@]} - 1; index >= 0; index--)); do
        unit=${service_names[$index]}
        [[ $unit == homekhelper-installer-recovery.service ]] && continue
        load_state=$(systemctl show --property=LoadState --value "$unit") \
            || fail "cannot inspect $unit before restoring interrupted install files; snapshot preserved"
        case "$load_state" in
            not-found)
                continue
                ;;
            loaded|merged|masked|stub)
                ;;
            *)
                fail "cannot determine whether $unit is safe to stop; snapshot preserved"
                ;;
        esac
        systemctl stop "$unit" >/dev/null 2>&1 \
            || fail "cannot stop $unit before restoring interrupted install files; snapshot preserved"
    done
fi

migration_marker=$(rooted_path var/lib/homekhelper-privileged/container-root-migration-v1.pending)
if [[ -e $migration_marker || -L $migration_marker ]]; then
    [[ -f $migration_marker && ! -L $migration_marker ]] \
        || fail 'container-root migration marker is unsafe; preserve both state paths for manual recovery'
    marker_owner=$(stat -c '%u' "$migration_marker" 2>/dev/null || stat -f '%u' "$migration_marker")
    marker_mode=$(stat -c '%a' "$migration_marker" 2>/dev/null || stat -f '%Lp' "$migration_marker")
    [[ $marker_owner == "$EUID" && $marker_mode == 600 \
        && $(cat -- "$migration_marker") == homekhelper-container-root-migration-v1 ]] \
        || fail 'container-root migration marker is invalid; preserve both state paths for manual recovery'
    legacy_container=$(rooted_path var/lib/homekhelper/privileged-containers)
    new_container=$(rooted_path var/lib/homekhelper-privileged/containers)
    if [[ -e $legacy_container || -L $legacy_container ]]; then
        [[ ! -L $legacy_container && -d $legacy_container \
            && ! -e $new_container && ! -L $new_container ]] \
            || fail 'container-root migration paths are ambiguous; preserve both for manual recovery'
    else
        [[ -d $new_container && ! -L $new_container ]] \
            || fail 'migrated container root is missing; preserve state for manual recovery'
        new_owner=$(stat -c '%u' "$new_container" 2>/dev/null || stat -f '%u' "$new_container")
        new_mode=$(stat -c '%a' "$new_container" 2>/dev/null || stat -f '%Lp' "$new_container")
        [[ $new_owner == 0 && $new_mode == 700 ]] \
            || fail 'migrated container root is not root:root mode 0700; preserve it for manual recovery'
        mv -- "$new_container" "$legacy_container" \
            || fail 'cannot roll back container-root migration; preserve both paths for manual recovery'
        sync -f "$(dirname -- "$new_container")"
        sync -f "$(dirname -- "$legacy_container")"
    fi
    rm -f -- "$migration_marker"
    sync -f "$(dirname -- "$migration_marker")"
fi

for index in "${!target_paths[@]}"; do
    relative_path=${target_paths[$index]}
    path=$(rooted_path "$relative_path")
    ensure_real_directory_chain "$(dirname -- "$path")"
    key=_${relative_path//\//_}
    if [[ ${target_presence[$index]} == present ]]; then
        snapshot="$pending/$key"
        [[ -f $snapshot && ! -L $snapshot ]] || fail "recovery snapshot is missing: $relative_path"
        actual_hash=$(sha256sum -- "$snapshot" | cut -d' ' -f1)
        [[ $actual_hash == "${target_backup_hashes[$index]}" ]] \
            || fail "recovery snapshot digest mismatch: $relative_path"
        temporary=$(mktemp "$(dirname -- "$path")/.homekhelper-recovery.XXXXXXXX") \
            || fail "cannot stage restored file: $relative_path"
        if ! cp -a -- "$snapshot" "$temporary" || ! mv -f -- "$temporary" "$path"; then
            rm -f -- "$temporary"
            fail "cannot restore file: $relative_path"
        fi
    elif [[ -e $path ]]; then
        current_hash=$(sha256sum -- "$path" | cut -d' ' -f1)
        [[ $current_hash == "${target_source_hashes[$index]}" ]] \
            || fail "leaving changed file untouched after interrupted install: $relative_path"
        rm -- "$path" || fail "cannot remove interrupted new file: $relative_path"
    fi
done

# Make the restored file bytes and directory entries durable before restarting services. If a
# power loss occurs before the recovery snapshot is removed, the next recovery can safely replay
# it; if the snapshot is removed, the restored install state has already reached stable storage.
for relative_path in "${target_paths[@]}"; do
    path=$(rooted_path "$relative_path")
    if [[ -e $path ]]; then
        sync -f -- "$path" || fail "cannot flush restored file: $relative_path"
    fi
    sync -f -- "$(dirname -- "$path")" \
        || fail "cannot flush restored directory: $(dirname -- "$relative_path")"
done

systemctl daemon-reload >/dev/null 2>&1 || fail 'systemd could not reload restored unit files'
for index in "${!service_names[@]}"; do
    unit=${service_names[$index]}
    case "${service_enable_states[$index]}" in
        enabled) systemctl enable "$unit" >/dev/null 2>&1 || fail "cannot re-enable $unit" ;;
        enabled-runtime) systemctl enable --runtime "$unit" >/dev/null 2>&1 || fail "cannot restore runtime enablement for $unit" ;;
        disabled|not-found) systemctl disable "$unit" >/dev/null 2>&1 || true ;;
        *) : ;;
    esac
done
if [[ $boot_recovery != true ]]; then
    for index in "${!service_names[@]}"; do
        unit=${service_names[$index]}
        if [[ ${service_active_states[$index]} == active ]]; then
            if [[ $unit == homekhelper-buildd@*.service ]]; then
                # These request-scoped services are Type=oneshot jobs. Resume the same UUID without
                # making recovery wait for a full plugin build to finish.
                systemctl start --no-block "$unit" >/dev/null 2>&1 \
                    || fail "cannot resume restored build request $unit"
                continue
            elif [[ $unit == homekhelper-installer-recovery.service ]]; then
                # This oneshot may itself be the caller during boot recovery. Its restored
                # enablement is sufficient; restarting it here would recurse into this helper.
                continue
            else
                # A failed candidate may have exhausted systemd's restart limit before rollback.
                # Clear that transient failure state so the restored unit can start normally.
                systemctl reset-failed "$unit" >/dev/null 2>&1 \
                    || fail "cannot clear failed state for restored $unit"
                systemctl restart "$unit" >/dev/null 2>&1 || fail "cannot restart restored $unit"
            fi
            systemctl is-active --quiet "$unit" || fail "restored service did not remain active: $unit"
        else
            systemctl stop "$unit" >/dev/null 2>&1 || true
        fi
    done
    for index in "${!service_names[@]}"; do
        if [[ ${service_names[$index]} == homekhelperd.service \
            && ${service_active_states[$index]} == active ]]; then
            health=''
            last_health_error=''
            health_ready=false
            for health_attempt in {1..30}; do
                if command -v curl >/dev/null 2>&1; then
                    if health=$(curl --fail --silent --show-error --connect-timeout 1 --max-time 3 \
                        http://127.0.0.1:9080/api/v1/health 2>&1); then
                        if ! homekhelper_health_json_is_ok "$health"; then
                            fail "restored daemon health endpoint returned a non-ok response: ${health:0:256}"
                        fi
                        health_ready=true
                        break
                    fi
                    last_health_error=${health:0:256}
                elif homekhelper_probe_health_without_curl 9080; then
                    health_ready=true
                    break
                else
                    last_health_error='bounded HTTP health probe failed'
                fi
                sleep 1
            done
            [[ $health_ready == true ]] \
                || fail "restored daemon did not answer its local health endpoint after 30 attempts: $last_health_error"
            printf 'restored daemon health endpoint passed after %d attempt(s)\n' "$health_attempt"
        fi
    done
else
    printf '%s\n' 'HomeKhelper interrupted installer files restored before systemd starts the services.'
fi

rm -rf -- "$pending" || fail 'restored state but could not remove the recovery snapshot'
sync -f -- "$rollback_parent" || fail 'restored state but could not flush the recovery journal removal'
printf '%s\n' 'HomeKhelper interrupted installer transaction was restored.'
