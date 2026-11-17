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
        usr/bin/homectl usr/bin/corec
        etc/systemd/system/homekhelperd.service
        etc/systemd/system/mnt-homekhelper-storage.mount
        etc/systemd/system/homekhelper-privileged.service
        etc/systemd/system/homekhelper-webdav.service
        etc/systemd/system/homekhelper-buildd@.service
        etc/systemd/system/homekhelper-builder.service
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
            etc/systemd/system/homekhelper-openvpn@.service|\
            etc/systemd/system/homekhelper-openvpn-client@.service|\
            etc/systemd/system/homekhelper-luks-boot@.service)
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

verify_builder_client_install() {
    local root=$1
    local directory="${root%/}/etc/homekhelper"
    local client_config="$directory/builder-client.env"
    local token_file="$directory/builder.token"
    local response_key="$directory/builder-response.pub"
    local ca_certificate="$directory/builder-ca.pem"
    local service_uid service_gid path

    if [[ ! -e $client_config && ! -L $client_config ]]; then
        for path in "$token_file" "$response_key" "$ca_certificate"; do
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
    [[ -f $response_key && ! -L $response_key ]] \
        || fail 'remote builder response key is missing or unsafe'
    [[ $(stat --format '%u:%g:%a' "$response_key") == 0:0:644 ]] \
        || fail 'remote builder response key must be root-owned mode 0644'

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
    grep -Fqx 'HOMEKHELPER_PLUGIN_BUILDER_PUBLIC_KEY=/etc/homekhelper/builder-response.pub' \
        "$client_config" || fail 'remote builder response key path is invalid'
    grep -Fqx 'HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token' \
        "$client_config" || fail 'remote builder token path is invalid'
    printf '%s\n' 'optional remote builder client: configured (credential metadata verified)'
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
        verify_linux_install_inventory "$diagnostics_root"
        command -v systemctl >/dev/null 2>&1 || fail 'systemctl is unavailable'
        for unit in homekhelper-privileged.service homekhelperd.service; do
            if ! systemctl is-active --quiet "$unit"; then
                fail "$unit is not active; inspect its journal locally"
            fi
            printf 'service %s: active\n' "$unit"
        done
        if systemctl is-active --quiet homekhelper-builder.service; then
            printf '%s\n' 'optional remote builder service: active'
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
