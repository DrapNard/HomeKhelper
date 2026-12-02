#!/usr/bin/env bash
# Read-only local install check. It prints service state and a small, non-secret health summary.
set -Eeuo pipefail

fail() { printf 'HomeKhelper diagnostics: %s\n' "$1" >&2; exit 1; }
readonly platform=$(uname -s)

verify_linux_install_inventory() {
    local root=$1 inventory="$1/usr/lib/homekhelper/installed-artifacts.sha256"
    local line digest relative path expected_mode actual_digest
    local worker_binary=false worker_service=false worker_socket=false
    local -A seen=()
    local -a required_paths=(
        usr/bin/homekhelperd usr/bin/homekhelper-privileged usr/bin/homekhelper-webdav
        usr/bin/homekhelper-generation-resolver usr/bin/homekhelper-buildd
        usr/bin/homekhelper-diagnostics
        usr/bin/homectl usr/bin/corec
        usr/lib/homekhelper/recover-debian-install.sh
        usr/lib/homekhelper/installer-health.sh
        etc/systemd/system/homekhelperd.service
        etc/systemd/system/mnt-homekhelper-storage.mount
        etc/systemd/system/homekhelper-privileged.service
        etc/systemd/system/homekhelper-webdav.service
        etc/systemd/system/homekhelper-buildd@.service
        etc/systemd/system/homekhelper-builder.service
        etc/systemd/system/homekhelper-core-release-refresh@.service
        etc/systemd/system/homekhelper-core-release-refresh-arm64@.service
        etc/systemd/system/homekhelper-core-release-prepare@.service
        etc/systemd/system/homekhelper-core-release-prepare-arm64@.service
        etc/systemd/system/homekhelper-installer-recovery.service
        etc/systemd/system/homekhelper-openvpn@.service
        etc/systemd/system/homekhelper-openvpn-client@.service
        etc/systemd/system/homekhelper-luks-boot@.service
    )

    [[ -f $inventory && ! -L $inventory ]] \
        || fail 'installed artifact inventory is missing or unsafe; run the verified installer to repair it'
    [[ $(stat --format '%u:%g:%a' "$inventory") == 0:0:644 ]] \
        || fail 'installed artifact inventory ownership or permissions are unsafe'
    command -v sha256sum >/dev/null 2>&1 || fail 'sha256sum is unavailable'

    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ ^([a-f0-9]{64})\ \ (.+)$ ]] \
            || fail 'installed artifact inventory has an invalid record'
        digest=${BASH_REMATCH[1]}
        relative=${BASH_REMATCH[2]}
        [[ -z ${seen[$relative]+x} ]] || fail 'installed artifact inventory has a duplicate path'
        case "$relative" in
            usr/bin/homekhelperd|usr/bin/homekhelper-privileged|usr/bin/homekhelper-webdav|\
            usr/bin/homekhelper-generation-resolver|usr/bin/homekhelper-buildd|\
            usr/bin/homekhelper-diagnostics|\
            usr/bin/homekhelper-wasm-component-worker|usr/bin/homectl|usr/bin/corec)
                expected_mode=755
                [[ $relative == usr/bin/homekhelper-wasm-component-worker ]] && worker_binary=true
                ;;
            etc/systemd/system/homekhelperd.service|\
            etc/systemd/system/mnt-homekhelper-storage.mount|\
            etc/systemd/system/homekhelper-privileged.service|\
            etc/systemd/system/homekhelper-webdav.service|\
            etc/systemd/system/homekhelper-buildd@.service|\
            etc/systemd/system/homekhelper-builder.service|\
            etc/systemd/system/homekhelper-core-release-refresh@.service|\
            etc/systemd/system/homekhelper-core-release-refresh-arm64@.service|\
            etc/systemd/system/homekhelper-core-release-prepare@.service|\
            etc/systemd/system/homekhelper-core-release-prepare-arm64@.service|\
            etc/systemd/system/homekhelper-installer-recovery.service|\
            etc/systemd/system/homekhelper-openvpn@.service|\
            etc/systemd/system/homekhelper-openvpn-client@.service|\
            etc/systemd/system/homekhelper-luks-boot@.service)
                expected_mode=644
                ;;
            usr/lib/homekhelper/recover-debian-install.sh)
                expected_mode=755
                ;;
            usr/lib/homekhelper/installer-health.sh)
                expected_mode=644
                ;;
            etc/systemd/system/homekhelper-wasm-component-worker.service)
                expected_mode=644
                worker_service=true
                ;;
            etc/systemd/system/homekhelper-wasm-component-worker.socket)
                expected_mode=644
                worker_socket=true
                ;;
            *) fail 'installed artifact inventory contains an unmanaged path' ;;
        esac

        path="$root/$relative"
        [[ -f $path && ! -L $path ]] || fail "installed file is missing or unsafe: $relative"
        [[ $(stat --format '%u:%g:%a' "$path") == "0:0:$expected_mode" ]] \
            || fail "installed file ownership or permissions differ from the package: $relative"
        actual_digest=$(sha256sum -- "$path") || fail "cannot hash installed file: $relative"
        actual_digest=${actual_digest%% *}
        [[ $actual_digest == "$digest" ]] || fail "installed file digest differs from the package: $relative"
        seen[$relative]=1
    done < "$inventory"

    for relative in "${required_paths[@]}"; do
        [[ -n ${seen[$relative]+x} ]] || fail "installed artifact inventory omits $relative"
    done
    [[ $worker_binary == "$worker_service" && $worker_binary == "$worker_socket" ]] \
        || fail 'optional component worker inventory is incomplete'
    printf 'installed artifacts: verified (%s files)\n' "${#seen[@]}"
}

verify_linux_generation_selection() {
    local root=$1
    local generation_root="${root%/}/var/lib/homekhelper-generations"
    local runtime_root=${HOMEKHELPER_DIAGNOSTICS_RUNTIME_ROOT:-/run/homekhelper}
    local runtime_link="$runtime_root/current-daemon"
    local current_pointer="$generation_root/current"
    local generation_id generation_directory expected_target actual_target metadata verification

    if [[ ! -e $generation_root && ! -L $generation_root ]]; then
        expected_target="${root%/}/usr/bin/homekhelperd"
        printf '%s\n' 'generation: package daemon (no activated generation)'
    else
        [[ -d $generation_root && ! -L $generation_root ]] \
            || fail 'generation root is missing or unsafe; inspect the generation installation'
        metadata=$(stat --format '%u:%g:%a' "$generation_root") \
            || fail 'cannot inspect generation root ownership'
        [[ $metadata == 0:0:755 ]] \
            || fail 'generation root must be root-owned mode 0755'

        if [[ ! -e $current_pointer && ! -L $current_pointer ]]; then
            expected_target="${root%/}/usr/bin/homekhelperd"
            printf '%s\n' 'generation: package daemon (no generation selected)'
        else
            [[ -f $current_pointer && ! -L $current_pointer ]] \
                || fail 'current generation pointer is missing or unsafe'
            metadata=$(stat --format '%u:%g:%a' "$current_pointer") \
                || fail 'cannot inspect current generation pointer ownership'
            [[ $metadata == 0:0:644 ]] \
                || fail 'current generation pointer must be root-owned mode 0644'
            generation_id=$(cat -- "$current_pointer") \
                || fail 'cannot read current generation pointer'
            [[ $generation_id =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] \
                || fail 'current generation pointer is not a canonical UUID'
            generation_directory="$generation_root/$generation_id"
            [[ -d $generation_directory && ! -L $generation_directory ]] \
                || fail 'selected generation directory is missing or unsafe'
            verify_linux_generation_tree "$generation_directory"
            verification=$("${root%/}/usr/bin/corec" verify "$generation_directory") \
                || fail 'selected generation failed payload or platform verification'
            [[ $verification == "verified $generation_id" ]] \
                || fail 'verified generation ID does not match the current pointer'
            expected_target="$generation_directory/bin/homekhelperd"
            printf 'generation: %s (payloads and selection verified)\n' "$generation_id"
        fi
    fi

    [[ -L $runtime_link ]] || fail 'resolved daemon runtime link is missing or unsafe'
    actual_target=$(readlink -- "$runtime_link") \
        || fail 'cannot read resolved daemon runtime link'
    [[ $actual_target == "$expected_target" ]] \
        || fail 'resolved daemon runtime link does not match the selected installation'
    printf '%s\n' 'generation runtime link: verified'
}

verify_linux_generation_tree() {
    local generation=$1 path metadata owner mode

    find -P "$generation" -mindepth 0 -print0 |
    while IFS= read -r -d '' path; do
        if [[ -L $path ]] || { [[ ! -f $path ]] && [[ ! -d $path ]]; }; then
            fail 'selected generation tree contains a symbolic link or unsupported file type'
        fi
        metadata=$(stat --format '%u:%a' "$path") \
            || fail 'cannot inspect selected generation tree ownership or permissions'
        [[ $metadata =~ ^([0-9]+):([0-7]+)$ ]] \
            || fail 'selected generation tree has invalid ownership or permission metadata'
        owner=${BASH_REMATCH[1]}
        mode=${BASH_REMATCH[2]}
        [[ $owner == 0 ]] \
            || fail 'selected generation tree contains an entry not owned by root'
        (( (8#$mode & 8#22) == 0 )) \
            || fail 'selected generation tree contains a group- or world-writable entry'
    done
}

verify_builder_client_install() {
    local root=$1
    local directory="${root%/}/etc/homekhelper"
    local client_config="$directory/builder-client.env"
    local token_file="$directory/builder.token"
    local ca_certificate="$directory/builder-ca.pem"
    local service_uid service_gid path

    if [[ ! -e $client_config && ! -L $client_config ]]; then
        for path in "$token_file" "$ca_certificate"; do
            [[ ! -e $path && ! -L $path ]] \
                || fail 'remote builder credential files exist without builder-client.env; inspect /etc/homekhelper'
        done
        printf '%s\n' 'optional remote builder client: disabled'
        return
    fi

    [[ -d $directory && ! -L $directory ]] \
        || fail 'remote builder configuration directory is unsafe'
    [[ -f $client_config && ! -L $client_config ]] \
        || fail 'remote builder client configuration is missing or unsafe'
    [[ $(stat --format '%u:%g:%a' "$client_config") == 0:0:600 ]] \
        || fail 'remote builder client configuration must be root-owned mode 0600'

    service_uid=$(id -u homekhelper 2>/dev/null) \
        || fail 'homekhelper service account is missing while the builder client is configured'
    service_gid=$(id -g homekhelper 2>/dev/null) \
        || fail 'homekhelper service group is missing while the builder client is configured'
    [[ $service_uid =~ ^[0-9]+$ && $service_gid =~ ^[0-9]+$ ]] \
        || fail 'homekhelper service identity is invalid'

    [[ -f $token_file && ! -L $token_file ]] \
        || fail 'remote builder token is missing or unsafe'
    [[ $(stat --format '%u:%g:%a' "$token_file") == "$service_uid:$service_gid:600" ]] \
        || fail 'remote builder token must be owned by homekhelper mode 0600'
    python3 - "$token_file" <<'PY' \
        || fail 'remote builder token has an invalid format; reconfigure the builder client'
from pathlib import Path
import re
import sys

token = Path(sys.argv[1]).read_bytes()
if token.endswith(b"\n"):
    token = token[:-1]
raise SystemExit(0 if re.fullmatch(rb"[A-Za-z0-9_-]{43}", token) else 1)
PY
    if grep -Fqx 'HOMEKHELPER_PLUGIN_BUILDER_CA_CERTIFICATE=/etc/homekhelper/builder-ca.pem' \
        "$client_config"; then
        [[ -f $ca_certificate && ! -L $ca_certificate ]] \
            || fail 'remote builder CA certificate is missing or unsafe'
        [[ $(stat --format '%u:%g:%a' "$ca_certificate") == 0:0:644 ]] \
            || fail 'remote builder CA certificate must be root-owned mode 0644'
    elif [[ -e $ca_certificate || -L $ca_certificate ]]; then
        fail 'remote builder CA certificate exists but is not referenced by its configuration'
    fi

    grep -Eq '^HOMEKHELPER_PLUGIN_BUILDER_URL=https://[^[:space:]]+$' "$client_config" \
        || fail 'remote builder URL is missing or is not HTTPS'
    grep -Eq '^HOMEKHELPER_PLUGIN_BUILDER_CATALOG_URL=https://raw\.githubusercontent\.com/[^[:space:]]+$' \
        "$client_config" || fail 'remote builder catalog URL is missing or is not immutable GitHub raw content'
    python3 - "$client_config" <<'PY' \
        || fail 'remote builder catalog URL must pin a full GitHub commit'
from pathlib import Path
import re
import sys

values = Path(sys.argv[1]).read_text().splitlines()
matches = [line.partition("=")[2] for line in values
           if line.startswith("HOMEKHELPER_PLUGIN_BUILDER_CATALOG_URL=")]
if len(matches) != 1:
    raise SystemExit(1)
path = matches[0].removeprefix("https://raw.githubusercontent.com/")
parts = path.split("/")
raise SystemExit(0 if len(parts) >= 4 and re.fullmatch(r"[A-Fa-f0-9]{40}", parts[2]) else 1)
PY
    grep -Fqx 'HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token' \
        "$client_config" || fail 'remote builder token path is invalid'
    printf '%s\n' 'optional remote builder client: configured (credential metadata verified)'
}

builder_health_url() {
    local root=$1
    local environment_directory="${root%/}/etc/homekhelper-builder"
    local environment_file="$environment_directory/builder.env"
    local bind='127.0.0.1:9444'
    local metadata

    if [[ -e $environment_directory || -L $environment_directory ]]; then
        [[ -d $environment_directory && ! -L $environment_directory ]] \
            || fail 'optional remote builder environment directory is unsafe'
    fi
    if [[ -e $environment_file || -L $environment_file ]]; then
        [[ -f $environment_file && ! -L $environment_file ]] \
            || fail 'optional remote builder environment file is missing or unsafe'
        metadata=$(stat --format '%u:%a' "$environment_file") \
            || fail 'cannot inspect optional remote builder environment file'
        [[ $metadata == 0:600 ]] \
            || fail 'optional remote builder environment file must be root-owned mode 0600'
        bind=$(python3 - "$environment_file" <<'PY' \
            || fail 'optional remote builder bind configuration is invalid'
from pathlib import Path
import re
import sys

lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
values = [line.split("=", 1)[1] for line in lines if line.startswith("HOMEKHELPER_BUILDER_BIND=")]
if len(values) > 1:
    raise SystemExit(1)
bind = values[0] if values else "127.0.0.1:9444"
match = re.fullmatch(r"(127\.0\.0\.1|\[::1\]):([0-9]{1,5})", bind)
if match is None or not 1 <= int(match.group(2)) <= 65535:
    raise SystemExit(1)
print(bind)
PY
        )
    fi

    case "$bind" in
        127.0.0.1:*) printf 'http://%s/healthz\n' "$bind" ;;
        '[::1]:'*) printf 'http://%s/healthz\n' "$bind" ;;
        *) fail 'optional remote builder must use a loopback health endpoint' ;;
    esac
}

verify_builder_service_health() {
    local root=$1
    local endpoint response health http_status status
    endpoint=$(builder_health_url "$root")
    response=$(curl --silent --show-error --connect-timeout 1 --max-time 3 \
        --write-out $'\n%{http_code}' "$endpoint") \
        || fail 'optional remote builder service is active but its loopback health endpoint is unavailable'
    http_status=${response##*$'\n'}
    health=${response%$'\n'*}
    [[ $http_status =~ ^[0-9]{3}$ ]] \
        || fail 'optional remote builder health endpoint returned an invalid HTTP status'
    status=$(printf '%s' "$health" | python3 -c '
import json, sys
try:
    payload = json.load(sys.stdin)
except (ValueError, TypeError):
    raise SystemExit(1)
status = payload.get("status") if isinstance(payload, dict) else None
if status not in {"ready", "near_limit", "full"}:
    raise SystemExit(1)
print(status)
') || fail 'optional remote builder health response is invalid'
    case "$status" in
        ready)
            [[ $http_status == 2?? ]] || fail "optional remote builder health returned HTTP $http_status"
            printf '%s\n' 'optional remote builder health: ready'
            ;;
        near_limit)
            [[ $http_status == 2?? ]] || fail "optional remote builder health returned HTTP $http_status"
            printf '%s\n' 'optional remote builder health: near cache limit'
            ;;
        full) fail 'optional remote builder cache is full; inspect builder capacity before retrying' ;;
    esac
}

case "$platform" in
    Linux)
        diagnostics_root=${HOMEKHELPER_DIAGNOSTICS_ROOT:-/}
        [[ -d $diagnostics_root && ! -L $diagnostics_root ]] \
            || fail 'diagnostics root must be a real directory'
        diagnostics_root=$(cd -- "$diagnostics_root" && pwd -P)
        rollback_parent="${diagnostics_root%/}/var/tmp"
        if [[ -d $rollback_parent ]] && find "$rollback_parent" -mindepth 1 -maxdepth 1 \
            -type d -name 'homekhelper-installer-rollback.*' -print -quit | grep --quiet .; then
            fail 'an interrupted install snapshot exists; run sudo /usr/lib/homekhelper/recover-debian-install.sh --recover'
        fi
        migration_marker="${diagnostics_root%/}/var/lib/homekhelper-privileged/container-root-migration-v1.pending"
        if [[ -e $migration_marker || -L $migration_marker ]]; then
            fail 'an interrupted container-root migration exists; run sudo /usr/lib/homekhelper/recover-debian-install.sh --recover'
        fi
        activation_journal="${diagnostics_root%/}/var/lib/homekhelper-generations/activation-recovery.json"
        if [[ -e $activation_journal || -L $activation_journal ]]; then
            fail 'a generation activation journal is pending; systemd recovery runs before daemon startup; if the service remains down, inspect its journal and run sudo systemctl restart homekhelperd'
        fi
        verify_linux_install_inventory "$diagnostics_root"
        verify_linux_generation_selection "$diagnostics_root"
        command -v systemctl >/dev/null 2>&1 || fail 'systemctl is unavailable'
        for unit in homekhelper-privileged.service homekhelperd.service; do
            if ! systemctl is-active --quiet "$unit"; then
                fail "$unit is not active; inspect its journal locally"
            fi
            printf 'service %s: active\n' "$unit"
        done
        if systemctl is-active --quiet homekhelper-builder.service; then
            printf '%s\n' 'optional remote builder service: active'
            verify_builder_service_health "$diagnostics_root"
        elif systemctl is-enabled --quiet homekhelper-builder.service 2>/dev/null; then
            fail 'optional remote builder service is enabled but inactive; inspect its journal locally'
        else
            printf '%s\n' 'optional remote builder service: disabled'
        fi
        verify_builder_client_install "$diagnostics_root"
        ;;
    Darwin)
        command -v launchctl >/dev/null 2>&1 || fail 'launchctl is unavailable'
        for label in org.homekhelper.privileged org.homekhelper.daemon; do
            if ! launchctl print "system/$label" >/dev/null 2>&1; then
                fail "$label is not loaded; inspect its launchd state locally"
            fi
            printf 'service %s: loaded\n' "$label"
        done
        ;;
    *)
        fail "unsupported diagnostic platform: $platform"
        ;;
esac

command -v curl >/dev/null 2>&1 || fail 'curl is unavailable'
readonly health=$(curl --fail --silent --show-error --connect-timeout 2 --max-time 5 \
    http://127.0.0.1:9080/api/v1/health) || fail 'local health endpoint did not respond'
if ! printf '%s' "$health" | python3 -c '
import json, sys
try:
    value = json.load(sys.stdin)
except (ValueError, TypeError):
    raise SystemExit("invalid health response")
if not isinstance(value, dict) or value.get("status") != "ok":
    raise SystemExit("service reports unhealthy state")
platform = value.get("platform")
if not isinstance(platform, dict):
    raise SystemExit("health response has no platform summary")
for field in ("os", "architecture", "support_level"):
    if not isinstance(platform.get(field), (str, dict)):
        raise SystemExit("health platform summary is incomplete")
print("health: ok")
print("platform: " + str(platform["os"]) + " / " + str(platform["architecture"]))
'; then
    fail 'health endpoint returned an invalid or unhealthy response'
fi
printf '%s\n' 'No logs, credentials, cookies, or configuration values were collected.'
