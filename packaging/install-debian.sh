#!/usr/bin/env bash
# Shared systemd installer for Debian 13, Fedora and Arch Linux. Source builds are handled by the
# Linux bootstrap before this privileged installer is invoked.
set -euo pipefail
umask 022

readonly service_user='homekhelper'
readonly service_group='homekhelper'
readonly state_directory='/var/lib/homekhelper'
readonly privileged_state_directory='/var/lib/homekhelper-privileged'
readonly legacy_container_directory="$state_directory/privileged-containers"
readonly generation_directory='/var/lib/homekhelper-generations'
readonly share_directory='/srv/homekhelper/shares'
readonly storage_mount_directory='/mnt/homekhelper/storage'
readonly unit_directory='/etc/systemd/system'
readonly binary_directory='/usr/bin'
readonly installed_inventory='/usr/lib/homekhelper/installed-artifacts.sha256'
readonly install_lock_directory='/run/homekhelper-installer'
readonly install_lock_path="$install_lock_directory/installer.lock"
artifacts=''
enable_services=false
allow_unsupported_filesystem=false
recover_only=false
plugin_profile=''

usage() {
    cat <<'USAGE'
Usage: sudo packaging/install-debian.sh --artifacts DIRECTORY [--profile minimal|max] [--enable] [--allow-unsupported-filesystem]
       sudo packaging/install-debian.sh --recover

DIRECTORY must contain executable homekhelperd, homekhelper-privileged,
homekhelper-webdav, homekhelper-generation-resolver, homekhelper-buildd,
homectl, and corec binaries built for this
host.
USAGE
}

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

validate_root_0700_directory() {
    local directory=$1 allow_daemon_traverse=${2:-false} owner mode expected_acl actual_acl daemon_uid
    [[ -d $directory && ! -L $directory ]] || fail "privileged state path is not a real directory: $directory"
    owner=$(stat --format '%u' "$directory")
    mode=$(stat --format '%a' "$directory")
    if [[ $owner == 0 && $mode == 700 ]]; then
        return
    fi
    if [[ $allow_daemon_traverse == true && $owner == 0 && $mode == 710 ]]; then
        daemon_uid=$(id --user "$service_user")
        expected_acl=$(printf 'user::rwx\nuser:%s:--x\ngroup::---\nmask::--x\nother::---' "$daemon_uid")
        actual_acl=$(getfacl --omit-header --numeric --absolute-names -- "$directory") \
            || fail "could not validate privileged state ACL: $directory"
        [[ $actual_acl == "$expected_acl" ]] \
            || fail "privileged state directory has an unsafe daemon ACL: $directory"
        return
    fi
    fail "privileged state directory must be root:root mode 0700 (or exact daemon-traverse ACL): $directory"
}

ensure_root_managed_directory() {
    local directory=$1 owner mode parent_owner parent_mode
    [[ -d /var/lib && ! -L /var/lib ]] || fail '/var/lib must be a real directory'
    parent_owner=$(stat --format '%u' /var/lib)
    parent_mode=$(stat --format '%a' /var/lib)
    [[ $parent_owner == 0 ]] || fail '/var/lib must be root-owned'
    (( (8#$parent_mode & 0022) == 0 )) \
        || fail '/var/lib must not be group/world writable'
    [[ ! -L $directory ]] || fail "managed system directory must not be a symbolic link: $directory"
    if [[ ! -e $directory ]]; then
        install --directory --owner root --group root --mode 0700 "$directory"
    fi
    [[ -d $directory && ! -L $directory ]] \
        || fail "managed system path is not a real directory: $directory"
    owner=$(stat --format '%u' "$directory")
    mode=$(stat --format '%a' "$directory")
    [[ $owner == 0 ]] || fail "managed system directory must be root-owned: $directory"
    (( (8#$mode & 0022) == 0 )) \
        || fail "managed system directory must not be group/world writable: $directory"
}

migrate_legacy_container_directory() {
    local destination="$privileged_state_directory/containers" owner mode marker="$privileged_state_directory/container-root-migration-v1.pending"
    if [[ -L $legacy_container_directory ]]; then
        fail "legacy container state is a symlink; preserve it and follow the privileged-state recovery instructions"
    fi
    if [[ -e $legacy_container_directory ]]; then
        [[ -d $legacy_container_directory ]] \
            || fail "legacy container state is not a directory; preserve it and follow the privileged-state recovery instructions"
        owner=$(stat --format '%u' "$legacy_container_directory")
        mode=$(stat --format '%a' "$legacy_container_directory")
        [[ $owner == 0 && $mode == 700 ]] \
            || fail "legacy container state is not root:root mode 0700; preserve it and follow the privileged-state recovery instructions"
        [[ ! -e $destination && ! -L $destination ]] \
            || fail "both legacy and new container roots exist; preserve both and resolve the migration manually"
        [[ ! -e $marker && ! -L $marker ]] \
            || fail 'an interrupted container-root migration needs recovery before retrying'
        (umask 077; printf '%s\n' 'homekhelper-container-root-migration-v1' > "$marker")
        sync -f "$marker"
        sync -f "$privileged_state_directory"
        mv -- "$legacy_container_directory" "$destination"
        sync -f "$privileged_state_directory"
        sync -f "$state_directory"
        legacy_container_migrated=true
    elif [[ ! -e $destination && ! -L $destination ]]; then
        install --directory --owner root --group root --mode 0700 "$destination"
    fi
    # The daemon receives only the exact traverse ACL on this private root. Backup restore adds
    # temporary rwX ACLs to one helper-created staging subvolume below it; allow that reviewed
    # traversal mode during upgrade without broadening the daemon's access to sibling volumes.
    validate_root_0700_directory "$destination" true
}

wait_for_daemon_health() {
    local attempt health
    for attempt in {1..30}; do
        if command -v curl >/dev/null 2>&1; then
            if health=$(curl --silent --show-error --fail --connect-timeout 1 --max-time 2 \
                http://127.0.0.1:9080/api/v1/health 2>/dev/null) \
                && homekhelper_health_json_is_ok "$health"; then
                return 0
            fi
        elif homekhelper_probe_health_without_curl 9080; then
            return 0
        fi
        sleep 1
    done
    systemctl --no-pager --full status homekhelperd.service >&2 || true
    journalctl --no-pager -u homekhelperd.service -n 80 >&2 || true
    printf '%s\n' 'error: homekhelperd did not become healthy within 30 seconds' >&2
    return 1
}

while (($#)); do
    case "$1" in
        --artifacts) (($# >= 2)) || fail '--artifacts requires a directory'; artifacts=$2; shift 2 ;;
        --profile) (($# >= 2)) || fail '--profile requires minimal or max'; plugin_profile=$2; shift 2 ;;
        --enable) enable_services=true; shift ;;
        --recover) recover_only=true; shift ;;
        --allow-unsupported-filesystem) allow_unsupported_filesystem=true; shift ;;
        --help) usage; exit 0 ;;
        *) fail "unknown argument: $1" ;;
    esac
done

[[ $EUID -eq 0 ]] || fail 'run this installer as root'
[[ -z $plugin_profile || $plugin_profile == minimal || $plugin_profile == max ]] \
    || fail '--profile must be either minimal or max'
command -v flock >/dev/null || fail 'flock is required to serialize installer and recovery transactions'
command -v python3 >/dev/null \
    || fail 'python3 is required for structured health checks and installation diagnostics'
[[ -d /run && ! -L /run ]] || fail '/run must be a real directory'
if [[ -e $install_lock_directory || -L $install_lock_directory ]]; then
    [[ -d $install_lock_directory && ! -L $install_lock_directory ]] \
        || fail 'installer lock directory is not a real directory'
    [[ $(stat --format '%u' "$install_lock_directory") == 0 \
        && $(stat --format '%a' "$install_lock_directory") == 700 ]] \
        || fail 'installer lock directory must be root-owned with mode 0700'
else
    install --directory --owner root --group root --mode 0700 "$install_lock_directory"
fi
[[ ! -e $install_lock_path && ! -L $install_lock_path ]] \
    || [[ -f $install_lock_path && ! -L $install_lock_path ]] \
    || fail 'installer lock path is not a regular file'
exec {install_lock_fd}> "$install_lock_path"
chmod 0600 "$install_lock_path"
flock --nonblock "$install_lock_fd" \
    || fail 'another HomeKhelper install or recovery transaction is already running'
template_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
diagnostics_source="$template_directory/homekhelper-diagnostics.sh"
if [[ ! -f $diagnostics_source || -L $diagnostics_source ]]; then
    diagnostics_source="$(dirname -- "$template_directory")/tools/installed_diagnostics.sh"
fi
# shellcheck source=packaging/installer-health.sh
source "$template_directory/installer-health.sh"
recovery_helper="$template_directory/recover-debian-install.sh"
[[ -f $recovery_helper && ! -L $recovery_helper && -x $recovery_helper ]] \
    || fail 'installer recovery helper is missing'
if [[ $recover_only == true ]]; then
    [[ -z $artifacts && $enable_services == false && $allow_unsupported_filesystem == false \
        && -z $plugin_profile ]] \
        || fail '--recover cannot be combined with install options'
    "$recovery_helper" --recover --lock-held
    exit 0
fi
[[ -f $diagnostics_source && ! -L $diagnostics_source && -x $diagnostics_source ]] \
    || fail 'read-only diagnostics command is missing'
# A previous process may have been killed after replacing a file. Replay its saved snapshot
# before preparing a new transaction or touching any installation paths.
"$recovery_helper" --recover --lock-held
[[ -n $artifacts && -d $artifacts && ! -L $artifacts ]] || fail '--artifacts must be a non-symbolic-link directory'
[[ ! -L /var/lib/homekhelper-build-results ]] || fail 'generation result directory must not be a symbolic link'
[[ -d /var/lib && ! -L /var/lib ]] || fail '/var/lib must be a real directory'
for directory in /mnt /mnt/homekhelper "$storage_mount_directory"; do
    [[ ! -L $directory ]] || fail "storage mount path must not contain symbolic links: $directory"
    [[ ! -e $directory || -d $directory ]] || fail "storage mount path component is not a directory: $directory"
done
[[ -r /etc/os-release ]] || fail 'cannot determine the Linux distribution'
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}" in
    debian) [[ ${VERSION_ID:-} == 13* ]] || fail 'this installer supports Debian 13 only' ;;
    fedora) [[ ${VERSION_ID:-} =~ ^[0-9]+$ ]] || fail 'could not determine Fedora release version' ;;
    arch) ;;
    *) fail 'this installer supports Debian 13, Fedora and Arch Linux only' ;;
esac
command -v systemctl >/dev/null || fail 'systemd is required'
command -v systemd-analyze >/dev/null || fail 'systemd-analyze is required'
command -v findmnt >/dev/null || fail 'findmnt is required'
command -v timeout >/dev/null || fail 'coreutils timeout is required for bounded daemon health checks'
command -v setfacl >/dev/null || fail 'the ACL tools are required for managed Btrfs backup snapshots (install the acl package)'

openssl3_runtime_found=false
if command -v ldconfig >/dev/null \
    && ldconfig -p 2>/dev/null | awk '$1 == "libssl.so.3" { found = 1 } END { exit !found }'; then
    openssl3_runtime_found=true
elif [[ -e /usr/lib/x86_64-linux-gnu/libssl.so.3 \
    || -e /usr/lib/aarch64-linux-gnu/libssl.so.3 \
    || -e /usr/lib64/libssl.so.3 ]]; then
    openssl3_runtime_found=true
fi
[[ $openssl3_runtime_found == true ]] \
    || fail 'the HomeKhelper release requires the OpenSSL 3 runtime (libssl.so.3)'

# No supported distro may install into an enforcing SELinux host until a reviewed HomeKhelper
# policy exists. Detect SELinux by its userspace tool or kernel interface and never weaken it.
selinux_active=false
if command -v selinuxenabled >/dev/null 2>&1; then
    selinuxenabled && selinux_active=true
elif [[ -r /sys/fs/selinux/enforce && $(< /sys/fs/selinux/enforce) == 1 ]]; then
    selinux_active=true
fi
if [[ $selinux_active == true ]]; then
    command -v getenforce >/dev/null \
        || fail 'cannot determine SELinux mode; refusing installation'
    [[ $(getenforce) != Enforcing ]] \
        || fail 'SELinux enforcing mode needs a reviewed HomeKhelper policy, which is not shipped in this release; SELinux was left unchanged'
fi

filesystem=$(findmnt --noheadings --output FSTYPE --target "$(dirname "$state_directory")" | tr -d '[:space:]')
if [[ $filesystem != btrfs && $allow_unsupported_filesystem != true ]]; then
    fail "HomeKhelper managed state requires Btrfs; found ${filesystem:-unknown}. Use --allow-unsupported-filesystem only for development/testing."
fi
if [[ $filesystem == btrfs ]]; then
    command -v btrfs >/dev/null || fail 'btrfs-progs is required for a Btrfs installation'
    if [[ -e $state_directory ]] && ! btrfs subvolume show "$state_directory" >/dev/null 2>&1; then
        fail "$state_directory exists but is not a Btrfs subvolume; migrate it deliberately before installation"
    fi
fi
for binary in homekhelperd homekhelper-privileged homekhelper-webdav homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    candidate="$artifacts/$binary"
    [[ -f $candidate && ! -L $candidate && -x $candidate ]] || fail "missing executable artifact: $candidate"
done
if [[ -e $artifacts/homekhelper-wasm-component-worker || -L $artifacts/homekhelper-wasm-component-worker ]]; then
    [[ -f $artifacts/homekhelper-wasm-component-worker \
        && ! -L $artifacts/homekhelper-wasm-component-worker \
        && -x $artifacts/homekhelper-wasm-component-worker ]] \
        || fail 'optional component worker artifact is unsafe'
fi

managed_binaries=(homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd homectl corec)
if [[ -f $artifacts/homekhelper-wasm-component-worker ]]; then
    managed_binaries+=(homekhelper-wasm-component-worker)
fi
managed_units=(homekhelperd.service homekhelper-privileged.service homekhelper-webdav.service \
    mnt-homekhelper-storage.mount \
    homekhelper-buildd@.service homekhelper-builder.service \
    homekhelper-core-release-refresh@.service \
    homekhelper-core-release-refresh-arm64@.service \
    homekhelper-core-release-prepare@.service \
    homekhelper-core-release-prepare-arm64@.service \
    homekhelper-installer-recovery.service \
    homekhelper-openvpn@.service homekhelper-openvpn-client@.service \
    homekhelper-luks-boot@.service)
worker_units_present=false
worker_service="$template_directory/systemd/homekhelper-wasm-component-worker.service"
worker_socket="$template_directory/systemd/homekhelper-wasm-component-worker.socket"
if [[ -e $worker_service || -L $worker_service || -e $worker_socket || -L $worker_socket ]]; then
    [[ -f $worker_service && ! -L $worker_service && -f $worker_socket && ! -L $worker_socket ]] \
        || fail 'component worker service and socket templates must be supplied together'
    [[ -f $artifacts/homekhelper-wasm-component-worker ]] \
        || fail 'component worker units require the component worker executable'
    managed_units+=(homekhelper-wasm-component-worker.service homekhelper-wasm-component-worker.socket)
    worker_units_present=true
fi
if [[ -f $artifacts/homekhelper-wasm-component-worker && $worker_units_present != true ]]; then
    fail 'component worker executable requires its service and socket templates'
fi
for unit in "${managed_units[@]}"; do
    [[ -f "$template_directory/systemd/$unit" && ! -L "$template_directory/systemd/$unit" ]] || fail "missing service template: $unit"
done

if ! getent group "$service_group" >/dev/null; then groupadd --system "$service_group"; fi
if ! id --user "$service_user" >/dev/null 2>&1; then
    useradd --system --gid "$service_group" --home-dir /nonexistent --shell /usr/sbin/nologin "$service_user"
fi
id --groups --name "$service_user" | tr ' ' '\n' | grep --fixed-strings --quiet "$service_group" || usermod --append --groups "$service_group" "$service_user"
if ! getent group homekhelper-wasm-auth >/dev/null; then
    groupadd --system homekhelper-wasm-auth
fi
if ! getent group homekhelper-builder >/dev/null; then
    groupadd --system homekhelper-builder
fi
if ! id --user homekhelper-builder >/dev/null 2>&1; then
    useradd --system --gid homekhelper-builder --home-dir /nonexistent \
        --shell /usr/sbin/nologin homekhelper-builder
fi
if [[ $worker_units_present == true ]]; then
    if ! getent group homekhelper-wasm >/dev/null; then
        groupadd --system homekhelper-wasm
    fi
    if ! id --user homekhelper-wasm >/dev/null 2>&1; then
        useradd --system --gid homekhelper-wasm --home-dir /nonexistent \
            --shell /usr/sbin/nologin homekhelper-wasm
    fi
    [[ $(id --group --name homekhelper-wasm) == homekhelper-wasm ]] \
        || fail 'component worker account must use its dedicated system group'
    [[ $(getent passwd homekhelper-wasm | cut -d: -f6) == /nonexistent \
        && $(getent passwd homekhelper-wasm | cut -d: -f7) == /usr/sbin/nologin ]] \
        || fail 'component worker account must have no home and no interactive shell'
fi

# The daemon unit's ReadWritePaths must exist before systemd creates its mount namespace.
# Protect every existing parent from replacement and never chmod/chown an active mounted volume.
ensure_root_mount_parent() {
    local directory=$1 owner mode
    if [[ ! -e $directory ]]; then
        install --directory --owner root --group root --mode 0755 "$directory"
    fi
    [[ -d $directory && ! -L $directory ]] || fail "storage path parent is not a real directory: $directory"
    owner=$(stat --format '%u' "$directory")
    mode=$(stat --format '%a' "$directory")
    [[ $owner == 0 ]] || fail "storage path parent must be root-owned: $directory"
    (( (8#$mode & 0022) == 0 )) || fail "storage path parent must not be group/world writable: $directory"
}

ensure_root_mount_parent /mnt
ensure_root_mount_parent /mnt/homekhelper
if [[ ! -e $storage_mount_directory ]]; then
    install --directory --owner root --group "$service_group" --mode 0750 \
        "$storage_mount_directory"
fi
[[ -d $storage_mount_directory && ! -L $storage_mount_directory ]] \
    || fail "storage mount path is not a real directory: $storage_mount_directory"
if ! findmnt --noheadings --mountpoint "$storage_mount_directory" >/dev/null 2>&1; then
    # An unmounted directory must remain under root control. Its permissions are left intact
    # when it already exists, so an upgrade never changes access to data stored there.
    storage_owner=$(stat --format '%u' "$storage_mount_directory")
    storage_mode=$(stat --format '%a' "$storage_mount_directory")
    [[ $storage_owner == 0 ]] || fail 'unmounted storage path must be root-owned'
    (( (8#$storage_mode & 0022) == 0 )) \
        || fail 'unmounted storage path must not be group/world writable'
fi

if [[ $filesystem == btrfs ]]; then
    if [[ ! -e $state_directory ]]; then
        btrfs subvolume create "$state_directory"
    fi
fi
install --directory --owner "$service_user" --group "$service_group" --mode 0700 "$state_directory"
install --directory --owner "$service_user" --group "$service_group" --mode 0700 "$state_directory/files"
install --directory --owner "$service_user" --group "$service_group" --mode 0700 "$state_directory/build-inbox"
# Privileged helper state lives outside the daemon's StateDirectory. Validate existing state
# instead of silently chmod/chowning it during an upgrade.
if [[ -e $privileged_state_directory || -L $privileged_state_directory ]]; then
    validate_root_0700_directory "$privileged_state_directory" true
else
    install --directory --owner root --group root --mode 0700 "$privileged_state_directory"
    validate_root_0700_directory "$privileged_state_directory" true
fi
# Core release candidates stay root-only outside the daemon-writable build inbox. The isolated
# network-enabled preparer can write only here; the offline buildd later consumes by fixed UUID.
install --directory --owner root --group root --mode 0700 \
    "$privileged_state_directory/core-release-prepared"
validate_root_0700_directory "$privileged_state_directory/core-release-prepared" true
# Root worker receipts live outside daemon-writable state and immutable generations. The
# daemon can read this root-owned directory but cannot modify it.
install --directory --owner root --group root --mode 0755 /var/lib/homekhelper-build-results
# Btrfs activation creates snapshots here. The buildd unit's ReadWritePaths must exist before
# systemd verifies and starts it, and this path must remain root-owned and non-writable by others.
ensure_root_managed_directory /var/lib/homekhelper-snapshots
# The container root is created or migrated only after both services are stopped below.
install --directory --owner root --group root --mode 0755 "$generation_directory"
install --directory --owner "$service_user" --group "$service_group" --mode 0750 "$share_directory"
install --directory --owner root --group "$service_group" --mode 0750 /etc/homekhelper
install --directory --owner root --group root --mode 0755 /usr/lib/homekhelper
# These typed provider include directories must exist before the privileged helper starts: its
# systemd sandbox permits only these paths and rejects missing ReadWritePaths at namespace setup.
install --directory --owner root --group root --mode 0755 /etc/samba/homekhelper.d /etc/exports.d
install_targets=()
declare -A target_sources=()
for binary in "${managed_binaries[@]}"; do
    target="$binary_directory/$binary"
    install_targets+=("$target")
    target_sources[$target]="$artifacts/$binary"
done
diagnostics_target="$binary_directory/homekhelper-diagnostics"
install_targets+=("$diagnostics_target")
target_sources[$diagnostics_target]="$diagnostics_source"
for unit in "${managed_units[@]}"; do
    target="$unit_directory/$unit"
    install_targets+=("$target")
    target_sources[$target]="$template_directory/systemd/$unit"
done
recovery_target='/usr/lib/homekhelper/recover-debian-install.sh'
install_targets+=("$recovery_target")
target_sources[$recovery_target]="$recovery_helper"
health_helper_target='/usr/lib/homekhelper/installer-health.sh'
install_targets+=("$health_helper_target")
target_sources[$health_helper_target]="$template_directory/installer-health.sh"
install_targets+=("$installed_inventory")

# Snapshot every destination before replacing any executable or service file. Keep the incomplete
# snapshot under a name the recovery scanner does not treat as committed. The final transaction
# name is published with one same-filesystem rename only after every backup and the complete
# recovery manifest are durable. Thus a crash while copying a backup cannot strand recovery behind
# an ambiguous `homekhelper-installer-rollback.*` directory before any target has changed.
readonly rollback_staging_directory=$(mktemp -d /var/tmp/.homekhelper-installer-staging.XXXXXXXX)
readonly rollback_directory="/var/tmp/homekhelper-installer-rollback.${rollback_staging_directory##*.}"
[[ ! -e $rollback_directory && ! -L $rollback_directory ]] \
    || fail 'recovery transaction destination already exists'
chmod 0700 "$rollback_staging_directory"
inventory_source=''
transaction_started=false
transaction_committed=false
legacy_container_migrated=false
rollback_published=false
cleanup_staging() {
    local status=$?
    trap - EXIT
    [[ -z $inventory_source ]] || rm -f -- "$inventory_source"
    [[ -z $profile_source ]] || rm -f -- "$profile_source"
    if [[ $transaction_started != true ]]; then
        if [[ $rollback_published == true ]]; then
            rm -rf -- "$rollback_directory"
        else
            rm -rf -- "$rollback_staging_directory"
        fi
    fi
    exit "$status"
}
trap cleanup_staging EXIT
profile_source=''
if [[ -z $plugin_profile ]]; then
    existing_profile_file='/etc/homekhelper/plugin-profile.env'
    if [[ -e $existing_profile_file || -L $existing_profile_file ]]; then
        [[ -f $existing_profile_file && ! -L $existing_profile_file ]] \
            || fail 'existing plugin profile must be a regular non-symlink file'
        profile_line=$(cat -- "$existing_profile_file")
        case "$profile_line" in
            HOMEKHELPER_PLUGIN_PROFILE=minimal) plugin_profile=minimal ;;
            HOMEKHELPER_PLUGIN_PROFILE=max) plugin_profile=max ;;
            *) fail 'existing plugin profile is invalid; choose --profile minimal or --profile max explicitly' ;;
        esac
    else
        plugin_profile=max
    fi
fi
profile_source=$(mktemp "$install_lock_directory/plugin-profile.XXXXXXXX")
printf 'HOMEKHELPER_PLUGIN_PROFILE=%s\n' "$plugin_profile" > "$profile_source"
chmod 0600 "$profile_source"
plugin_profile_target='/etc/homekhelper/plugin-profile.env'
install_targets+=("$plugin_profile_target")
target_sources[$plugin_profile_target]="$profile_source"
declare -A target_was_present=()
declare -A active_before=()
declare -A enabled_before=()
pending_install_file=''
for target in "${install_targets[@]}"; do
    [[ ! -L $target ]] || fail "refusing to replace a symbolic-link install destination: $target"
    [[ ! -e $target || -f $target ]] || fail "refusing to replace a non-file install destination: $target"
    key=${target//\//_}
    if [[ -f $target ]]; then
        cp -a -- "$target" "$rollback_staging_directory/$key"
        target_was_present[$target]=true
    else
        target_was_present[$target]=false
    fi
done
# A recovery manifest must never become durable before the bytes it references. Persist each
# captured file and the directory entries before preparing the journal's ready marker.
for target in "${install_targets[@]}"; do
    if [[ ${target_was_present[$target]} == true ]]; then
        key=${target//\//_}
        sync -f "$rollback_staging_directory/$key"
    fi
done
sync -f "$rollback_staging_directory"
state_units=(homekhelper-privileged.service homekhelperd.service homekhelper-builder.service \
    homekhelper-installer-recovery.service)
buildd_units=()
capture_active_buildd_units() {
    local buildd_unit buildd_load buildd_active buildd_sub
    declare -A seen_buildd_units=()
    while read -r buildd_unit buildd_load buildd_active buildd_sub; do
        [[ $buildd_unit =~ ^homekhelper-buildd@[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.service$ ]] || continue
        [[ $buildd_active == active || $buildd_active == activating ]] || continue
        [[ -z ${seen_buildd_units[$buildd_unit]+x} ]] || continue
        seen_buildd_units[$buildd_unit]=1
        buildd_units+=("$buildd_unit")
        state_units+=("$buildd_unit")
        active_before[$buildd_unit]=true
    done < <(systemctl list-units --all --type=service --no-legend \
        'homekhelper-buildd@*.service' 2>/dev/null || true)
}
resume_buildd_units() {
    local buildd_unit
    for buildd_unit in "${buildd_units[@]}"; do
        # buildd is a oneshot instance and becomes inactive after finishing. `start --no-block`
        # replays the same durable request UUID without waiting for the deployment to finish.
        systemctl start --no-block "$buildd_unit"
    done
}
capture_active_buildd_units
declare -A seen_luks_boot_units=()
while read -r luks_boot_unit luks_boot_state luks_boot_preset; do
    [[ $luks_boot_unit =~ ^homekhelper-luks-boot@[a-z0-9-]+\.service$ ]] || continue
    [[ -z ${seen_luks_boot_units[$luks_boot_unit]+x} ]] || continue
    seen_luks_boot_units[$luks_boot_unit]=1
    state_units+=("$luks_boot_unit")
done < <(systemctl list-unit-files --type=service --no-legend 'homekhelper-luks-boot@*.service' 2>/dev/null || true)
while read -r luks_boot_unit luks_boot_load luks_boot_active luks_boot_sub; do
    [[ $luks_boot_unit =~ ^homekhelper-luks-boot@[a-z0-9-]+\.service$ ]] || continue
    [[ -z ${seen_luks_boot_units[$luks_boot_unit]+x} ]] || continue
    seen_luks_boot_units[$luks_boot_unit]=1
    state_units+=("$luks_boot_unit")
done < <(systemctl list-units --all --type=service --no-legend 'homekhelper-luks-boot@*.service' 2>/dev/null || true)
if [[ $worker_units_present == true ]]; then
    state_units+=(homekhelper-wasm-component-worker.service homekhelper-wasm-component-worker.socket)
fi
for unit in "${state_units[@]}"; do
    if [[ -z ${active_before[$unit]+x} ]]; then
        if systemctl is-active --quiet "$unit"; then active_before[$unit]=true; else active_before[$unit]=false; fi
    fi
    enabled_before[$unit]=$(systemctl is-enabled "$unit" 2>/dev/null || true)
done

# Make a complete, strictly parsed recovery journal durable before the first target is changed.
# A crash while writing this temporary journal is safe: transaction_started is still false and
# the recovery helper ignores journal-less staging directories.
inventory_source=$(mktemp "$install_lock_directory/installed-artifacts.XXXXXXXX")
{
    for binary in "${managed_binaries[@]}"; do
        digest=$(sha256sum -- "${target_sources[$binary_directory/$binary]}" | cut -d' ' -f1)
        printf '%s  usr/bin/%s\n' "$digest" "$binary"
    done
    digest=$(sha256sum -- "${target_sources[$diagnostics_target]}" | cut -d' ' -f1)
    printf '%s  usr/bin/homekhelper-diagnostics\n' "$digest"
    for unit in "${managed_units[@]}"; do
        digest=$(sha256sum -- "${target_sources[$unit_directory/$unit]}" | cut -d' ' -f1)
        printf '%s  etc/systemd/system/%s\n' "$digest" "$unit"
    done
    for helper in recover-debian-install.sh installer-health.sh; do
        helper_target="/usr/lib/homekhelper/$helper"
        digest=$(sha256sum -- "${target_sources[$helper_target]}" | cut -d' ' -f1)
        printf '%s  usr/lib/homekhelper/%s\n' "$digest" "$helper"
    done
} > "$inventory_source"
chmod 0600 "$inventory_source"
sync -f "$inventory_source"
target_sources[$installed_inventory]="$inventory_source"

manifest_temporary="$rollback_staging_directory/manifest.tmp"
{
    printf '%s\n' 'format homekhelper-installer-recovery-v2'
    for target in "${install_targets[@]}"; do
        relative_target=${target#/}
        key=${target//\//_}
        source_digest=$(sha256sum -- "${target_sources[$target]}" | cut -d' ' -f1)
        if [[ ${target_was_present[$target]} == true ]]; then
            backup_digest=$(sha256sum -- "$rollback_staging_directory/$key" | cut -d' ' -f1)
            printf 'file %s present %s %s\n' "$relative_target" "$source_digest" "$backup_digest"
        else
            printf 'file %s absent %s -\n' "$relative_target" "$source_digest"
        fi
    done
    for unit in "${state_units[@]}"; do
        active_state=inactive
        [[ ${active_before[$unit]} == true ]] && active_state=active
        printf 'service %s %s %s\n' "$unit" "$active_state" "${enabled_before[$unit]:-not-found}"
    done
    printf '%s\n' ready
} > "$manifest_temporary"
sync -f "$manifest_temporary"
mv -f -- "$manifest_temporary" "$rollback_staging_directory/manifest"
sync -f "$rollback_staging_directory"
mv -T -- "$rollback_staging_directory" "$rollback_directory"
rollback_published=true
sync -f /var/tmp

stop_transaction_units() {
    local index unit load_state stop_failed=false
    local -a units=("$@")
    for ((index = ${#units[@]} - 1; index >= 0; index--)); do
        unit=${units[$index]}
        load_state=$(systemctl show --property=LoadState --value "$unit" 2>/dev/null) || {
            stop_failed=true
            continue
        }
        case "$load_state" in
            not-found) continue ;;
            loaded|merged|masked|stub) ;;
            *)
                stop_failed=true
                continue
                ;;
        esac
        systemctl stop "$unit" >/dev/null 2>&1 || stop_failed=true
    done
    [[ $stop_failed == false ]]
}

finish_install() {
    local status=$1 rollback_failed=false unit target key temporary_restore enabled_state
    trap - EXIT ERR INT TERM HUP
    set +e
    if [[ -n $pending_install_file ]]; then
        rm -f -- "$pending_install_file"
        pending_install_file=''
    fi
    if (( status != 0 )) && [[ $transaction_started == true && $transaction_committed != true ]]; then
        printf '%s\n' 'HomeKhelper installer failed; restoring the previous executable and unit set.' >&2
        # Stop only the units whose state was captured for this transaction. In particular, a
        # legacy package without the optional worker must not stop a worker left by an earlier
        # release, because that worker is outside this installer transaction. Never overwrite
        # executable or unit files if systemd cannot confirm it can stop the current service set.
        if ! stop_transaction_units "${state_units[@]}"; then
            rollback_failed=true
            printf '%s\n' 'HomeKhelper installer rollback could not stop every transaction unit; preserving the recovery snapshot without replacing files.' >&2
        else
            if [[ $legacy_container_migrated == true \
                && ! -e $legacy_container_directory && ! -L $legacy_container_directory \
                && -d $privileged_state_directory/containers \
                && ! -L $privileged_state_directory/containers ]]; then
                mv -- "$privileged_state_directory/containers" "$legacy_container_directory" \
                    || rollback_failed=true
                rm -f -- "$privileged_state_directory/container-root-migration-v1.pending" \
                    || rollback_failed=true
                sync -f "$privileged_state_directory" || rollback_failed=true
            fi
            for target in "${install_targets[@]}"; do
                key=${target//\//_}
                if [[ ${target_was_present[$target]} == true ]]; then
                    temporary_restore=$(mktemp "$(dirname -- "$target")/.homekhelper-rollback.XXXXXXXX") || {
                        rollback_failed=true
                        continue
                    }
                    if ! cp -a -- "$rollback_directory/$key" "$temporary_restore" \
                        || ! mv -f -- "$temporary_restore" "$target"; then
                        rm -f -- "$temporary_restore"
                        rollback_failed=true
                    fi
                elif [[ -e $target || -L $target ]]; then
                    # An originally absent path may have been created concurrently. Remove it only if
                    # it still exactly matches the candidate file this transaction was installing.
                    if [[ -f $target && ! -L $target ]] && cmp --silent -- "${target_sources[$target]}" "$target"; then
                        rm -f -- "$target" || rollback_failed=true
                    else
                        printf 'Rollback left an unrecognized file untouched: %s\n' "$target" >&2
                        rollback_failed=true
                    fi
                fi
                # Persist each rollback rename/removal before systemd reloads or restarts the
                # restored installation. Otherwise a power loss immediately after a reported
                # rollback could leave the candidate bytes on disk despite a successful return.
                if [[ -f $target && ! -L $target ]]; then
                    sync -f -- "$target" || rollback_failed=true
                fi
                sync -f -- "$(dirname -- "$target")" || rollback_failed=true
            done
            systemctl daemon-reload >/dev/null 2>&1 || rollback_failed=true
            for unit in "${state_units[@]}"; do
                enabled_state=${enabled_before[$unit]:-}
                case "$enabled_state" in
                    enabled) systemctl enable "$unit" >/dev/null 2>&1 || rollback_failed=true ;;
                    enabled-runtime) systemctl enable --runtime "$unit" >/dev/null 2>&1 || rollback_failed=true ;;
                    disabled|not-found) systemctl disable "$unit" >/dev/null 2>&1 || true ;;
                    *) : ;; # Preserve static, linked and masked states exactly as captured.
                esac
            done
            for unit in "${state_units[@]}"; do
                if [[ ${active_before[$unit]:-false} == true ]]; then
                    if [[ $unit =~ ^homekhelper-buildd@ ]]; then
                        systemctl start --no-block "$unit" >/dev/null 2>&1 || rollback_failed=true
                    else
                        systemctl restart "$unit" >/dev/null 2>&1 || rollback_failed=true
                    fi
                else
                    systemctl stop "$unit" >/dev/null 2>&1 || true
                fi
            done
            if [[ ${active_before[homekhelperd.service]:-false} == true ]] \
                && ! wait_for_daemon_health; then
                rollback_failed=true
            fi
        fi
        if [[ $rollback_failed == true ]]; then
            printf '%s\n' 'HomeKhelper installer rollback could not restore all prior files/services; inspect the service journal.' >&2
            status=1
        else
            printf '%s\n' 'HomeKhelper installer rollback restored the previous files and service state.' >&2
        fi
    fi
    if [[ -n $inventory_source ]]; then
        rm -f -- "$inventory_source" || {
            printf '%s\n' 'Could not remove the private candidate inventory staging file.' >&2
            if (( status == 0 )); then status=1; fi
        }
        inventory_source=''
    fi
    if [[ -n $profile_source ]]; then
        rm -f -- "$profile_source" || {
            printf '%s\n' 'Could not remove the plugin profile staging file.' >&2
            if (( status == 0 )); then status=1; fi
        }
        profile_source=''
    fi
    if [[ $rollback_failed == true ]]; then
        printf 'Preserved recovery snapshot: %s\n' "$rollback_directory" >&2
    else
        rm -rf -- "$rollback_directory"
        if (( status == 0 )) || [[ $legacy_container_migrated == true ]]; then
            rm -f -- "$privileged_state_directory/container-root-migration-v1.pending"
            sync -f "$privileged_state_directory"
        fi
    fi
    exit "$status"
}

install_atomically() {
    local source=$1 target=$2 mode=$3
    pending_install_file=$(mktemp "$(dirname -- "$target")/.homekhelper-install.XXXXXXXX") || return 1
    install --owner root --group root --mode "$mode" -- "$source" "$pending_install_file" || return 1
    mv -f -- "$pending_install_file" "$target" || return 1
    pending_install_file=''
}

trap 'finish_install "$?"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

transaction_started=true
if ((${#buildd_units[@]} > 0)); then
    # Stop dispatch before stopping the captured workers. This prevents the daemon from creating a
    # new UUID worker while its executable and unit template are being replaced.
    if ! stop_transaction_units homekhelperd.service "${buildd_units[@]}"; then
        printf '%s\n' 'Could not stop the daemon and active generation workers before upgrade.' >&2
        exit 1
    fi
fi
# Install the recovery code before writing the container migration marker, so an interrupted
# migration is always interpreted by a recovery helper that understands that marker.
install_atomically "$recovery_helper" "$recovery_target" 0755
install_atomically "$template_directory/installer-health.sh" "$health_helper_target" 0644
install_atomically "$diagnostics_source" "$diagnostics_target" 0755
# The legacy directory's parent was daemon-writable, so stop both services before inspecting or
# moving it. The old tree is accepted only with a root-owned, mode-0700 top directory and the new
# root must be absent. The move preserves all data; rollback moves it back if installation fails.
if [[ -e $legacy_container_directory || -L $legacy_container_directory ]]; then
    systemctl stop homekhelperd.service homekhelper-privileged.service
fi
migrate_legacy_container_directory
for binary in "${managed_binaries[@]}"; do
    install_atomically "$artifacts/$binary" "$binary_directory/$binary" 0755
done
for unit in "${managed_units[@]}"; do
    install_atomically "$template_directory/systemd/$unit" "$unit_directory/$unit" 0644
done
install_atomically "$profile_source" "$plugin_profile_target" 0644
install_atomically "$inventory_source" "$installed_inventory" 0644

# OpenVPN is an optional provider. Its template units are installed so an explicit provider
# activation can use them later, but `systemd-analyze verify` resolves ExecStart eagerly and
# would otherwise reject a minimal installation where `/usr/sbin/openvpn` is intentionally
# absent. The mandatory daemon units are always verified; OpenVPN units are verified once their
# optional binary exists.
systemd-analyze verify "$unit_directory/homekhelperd.service" \
    "$unit_directory/homekhelper-privileged.service" \
    "$unit_directory/homekhelper-installer-recovery.service" \
    "$unit_directory/homekhelper-buildd@.service" \
    "$unit_directory/homekhelper-core-release-refresh@.service" \
    "$unit_directory/homekhelper-core-release-refresh-arm64@.service" \
    "$unit_directory/homekhelper-core-release-prepare@.service" \
    "$unit_directory/homekhelper-core-release-prepare-arm64@.service" \
    "$unit_directory/homekhelper-builder.service" \
    "$unit_directory/homekhelper-webdav.service" \
    "$unit_directory/mnt-homekhelper-storage.mount" \
    "$unit_directory/homekhelper-luks-boot@.service"
if [[ -x /usr/sbin/openvpn ]]; then
    systemd-analyze verify "$unit_directory/homekhelper-openvpn@.service" "$unit_directory/homekhelper-openvpn-client@.service"
fi
if [[ $worker_units_present == true ]]; then
    systemd-analyze verify \
        "$unit_directory/homekhelper-wasm-component-worker.service" \
        "$unit_directory/homekhelper-wasm-component-worker.socket"
fi
systemctl daemon-reload
# Keep the recovery oneshot enabled even when the operator chooses not to start HomeKhelper yet.
# It has no resident process after boot and guards both core units before their normal startup.
systemctl enable homekhelper-installer-recovery.service
if [[ $enable_services == true ]]; then
    # `enable --now` starts an inactive unit but does not replace an already running process.
    # Artifacts were installed in place above, so restart in dependency order to guarantee the
    # active daemon and helper match this installation.
    systemctl enable homekhelper-privileged.service homekhelperd.service
    systemctl restart homekhelper-privileged.service
    systemctl restart homekhelperd.service
    if [[ $worker_units_present == true ]]; then
        # The component process is activated only through its restricted Unix socket.
        systemctl enable --now homekhelper-wasm-component-worker.socket
    fi
    systemctl is-active --quiet homekhelper-privileged.service
    systemctl is-active --quiet homekhelperd.service
    wait_for_daemon_health
elif [[ ${active_before[homekhelper-privileged.service]:-false} == true \
    || ${active_before[homekhelperd.service]:-false} == true ]]; then
    # A migration stops the old processes before moving state. Restore their previously active
    # state even when this invocation was not asked to enable a fresh installation.
    [[ ${active_before[homekhelper-privileged.service]:-false} != true ]] \
        || systemctl restart homekhelper-privileged.service
    [[ ${active_before[homekhelperd.service]:-false} != true ]] \
        || systemctl restart homekhelperd.service
fi
if [[ ${active_before[homekhelper-builder.service]:-false} == true ]]; then
    # Upgrade the optional builder only when the operator had already enabled it. An inactive,
    # disabled builder remains untouched on ordinary installation and daemon restart.
    systemctl restart homekhelper-builder.service
    systemctl is-active --quiet homekhelper-builder.service
fi
resume_buildd_units
if [[ $filesystem != btrfs ]]; then
    printf '%s\n' "warning: installed on ${filesystem:-unknown}; SnapshotFS guarantees are unavailable." >&2
fi
transaction_committed=true
printf '%s\n' 'HomeKhelper installation completed.'
