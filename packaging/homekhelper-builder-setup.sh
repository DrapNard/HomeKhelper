#!/usr/bin/env bash
# Configure the optional GitHub-digest-verified plugin builder server or client.
set -Eeuo pipefail
umask 077

fail() { printf 'HomeKhelper builder setup: %s\n' "$1" >&2; exit 1; }
usage() {
    cat >&2 <<'USAGE'
Usage:
  sudo packaging/homekhelper-builder-setup.sh server \
    --catalog-url IMMUTABLE_GITHUB_CATALOG_URL --base-generation DIRECTORY \
    [--registry-ca-certificate PEM]
  sudo packaging/homekhelper-builder-setup.sh server-enable
  sudo packaging/homekhelper-builder-setup.sh server-disable
  sudo packaging/homekhelper-builder-setup.sh client \
    --endpoint HTTPS_URL --catalog-url IMMUTABLE_GITHUB_CATALOG_URL \
    --token-file PRIVATE_TOKEN [--ca-certificate PEM]
  sudo packaging/homekhelper-builder-setup.sh client-refresh-catalog \
    --catalog-url IMMUTABLE_GITHUB_CATALOG_URL
  sudo packaging/homekhelper-builder-setup.sh client-remove

The server binds to loopback. Expose it only through a reviewed HTTPS reverse proxy with an
explicit client allowlist. Plugin source and release payload digests are verified against
GitHub; this setup has no signing-key authority.
USAGE
    exit 2
}

need_root() { [[ $EUID == 0 ]] || fail 'run this command as root'; }
require_regular_file() {
    [[ $1 == /* && -f $1 && ! -L $1 ]] || fail "expected an absolute regular file: $1"
}
require_private_file() {
    local owner mode
    require_regular_file "$1"
    owner=$(stat --format '%u' -- "$1")
    mode=$(stat --format '%a' -- "$1")
    [[ $owner == 0 && $mode =~ ^[0-7]+$ && $((8#$mode & 077)) == 0 ]] \
        || fail "private credential must be root-owned and inaccessible to group/others: $1"
}
validate_https_url() {
    python3 - "$1" <<'PY' || fail 'URL must be HTTPS without userinfo, query, or fragment'
from sys import argv
from urllib.parse import urlsplit

value = argv[1]
try:
    parsed = urlsplit(value)
    valid = (
        parsed.scheme == "https"
        and bool(parsed.hostname)
        and parsed.username is None
        and parsed.password is None
        and parsed.query == ""
        and parsed.fragment == ""
        and not any(character.isspace() or ord(character) < 32 for character in value)
    )
except ValueError:
    valid = False
raise SystemExit(0 if valid else 1)
PY
}
validate_catalog_url() {
    validate_https_url "$1"
    python3 - "$1" <<'PY' || fail 'catalog URL must pin an immutable raw.githubusercontent.com commit'
import re
import sys
from urllib.parse import urlsplit

url = urlsplit(sys.argv[1])
parts = url.path.strip('/').split('/')
valid = (
    url.hostname == 'raw.githubusercontent.com'
    and len(parts) >= 4
    and re.fullmatch(r'[A-Fa-f0-9]{40}', parts[2]) is not None
)
raise SystemExit(0 if valid else 1)
PY
}
validate_token_file() {
    local token
    require_private_file "$1"
    token=$(<"$1")
    token=${token%$'\n'}
    [[ $token =~ ^[A-Za-z0-9_-]{43}$ ]] || fail 'token must be a 43-character base64url credential'
}
validate_optional_ca() {
    local owner mode
    [[ -z $1 ]] && return
    require_regular_file "$1"
    owner=$(stat --format '%u' -- "$1")
    mode=$(stat --format '%a' -- "$1")
    [[ $owner == 0 && $mode =~ ^[0-7]+$ && $((8#$mode & 022)) == 0 ]] \
        || fail "CA certificate must be root-owned and not group/world-writable: $1"
}
atomic_write() {
    local destination=$1 mode=$2 owner=$3 group=$4 temporary="${1}.tmp.$$"
    [[ ! -e $destination && ! -L $destination ]] || fail "refusing to replace existing file: $destination"
    cat > "$temporary"
    chmod "$mode" "$temporary"
    chown "$owner:$group" "$temporary"
    sync -f "$temporary"
    mv -- "$temporary" "$destination"
    sync -f "$(dirname -- "$destination")"
}
atomic_replace() {
    local destination=$1 mode=$2 owner=$3 group=$4 temporary="${1}.tmp.$$"
    [[ -f $destination && ! -L $destination ]] || fail "refusing to replace non-regular file: $destination"
    cat > "$temporary"
    chmod "$mode" "$temporary"
    chown "$owner:$group" "$temporary"
    sync -f "$temporary"
    mv -f -- "$temporary" "$destination"
    sync -f "$(dirname -- "$destination")"
}
builder_service_health_check() {
    local attempt health_file
    command -v curl >/dev/null || return 1
    health_file=$(mktemp) || return 1
    for ((attempt = 1; attempt <= 30; attempt++)); do
        if curl --fail --silent --show-error --max-time 2 \
            http://127.0.0.1:9444/healthz > "$health_file" 2>/dev/null \
            && python3 - "$health_file" <<'PY'
import json
import sys
try:
    with open(sys.argv[1], encoding='utf-8') as stream:
        health = json.load(stream)
except (OSError, ValueError):
    raise SystemExit(1)
raise SystemExit(0 if health.get('status') == 'ready' else 1)
PY
        then
            rm -f -- "$health_file"
            return 0
        fi
        sleep 1
    done
    rm -f -- "$health_file"
    return 1
}
validate_server_configuration() {
    local directory=/etc/homekhelper-builder path name
    [[ -d $directory && ! -L $directory \
        && $(stat --format '%U:%G:%a' -- "$directory") == root:homekhelper-builder:750 ]] \
        || fail 'builder server configuration directory is missing or unsafe'
    for name in builder.env auth.token; do
        path=$directory/$name
        [[ -f $path && ! -L $path ]] || fail "managed builder file is missing: $name"
    done
    [[ $(stat --format '%U:%G:%a' -- "$directory/builder.env") == root:root:600 ]] \
        || fail 'builder environment file ownership or mode is unsafe'
    [[ $(stat --format '%U:%G:%a' -- "$directory/auth.token") == homekhelper-builder:homekhelper-builder:600 ]] \
        || fail 'builder authentication token ownership or mode is unsafe'
    validate_token_file "$directory/auth.token"
    local -a lines=()
    mapfile -t lines < "$directory/builder.env"
    [[ ${#lines[@]} == 3 || ${#lines[@]} == 4 ]] \
        || fail 'builder environment file has an unexpected format'
    [[ ${lines[0]} == HOMEKHELPER_BUILDER_REGISTRY_URL=* \
        && ${lines[1]} == HOMEKHELPER_BUILDER_AUTH_TOKEN_FILE=/etc/homekhelper-builder/auth.token \
        && ${lines[2]} == HOMEKHELPER_BUILDER_BOOTSTRAP_BASE_GENERATION_ID=* ]] \
        || fail 'builder environment file is not in the managed hash-only format'
    validate_catalog_url "${lines[0]#*=}"
    [[ ${lines[2]#*=} =~ ^[0-9a-fA-F-]{36}$ ]] || fail 'builder base generation ID is invalid'
    if ((${#lines[@]} == 4)); then
        [[ ${lines[3]} == HOMEKHELPER_BUILDER_REGISTRY_CA_CERTIFICATE=/etc/homekhelper-builder/registry-ca.pem ]] \
            || fail 'builder registry CA setting is not managed'
        [[ -f $directory/registry-ca.pem && ! -L $directory/registry-ca.pem \
            && $(stat --format '%U:%G:%a' -- "$directory/registry-ca.pem") == root:homekhelper-builder:640 ]] \
            || fail 'builder registry CA file ownership or mode is unsafe'
    elif [[ -e $directory/registry-ca.pem || -L $directory/registry-ca.pem ]]; then
        fail 'an unconfigured builder registry CA file exists; preserve and inspect it'
    fi
    while IFS= read -r -d '' path; do
        name=${path##*/}
        case "$name" in builder.env|auth.token|registry-ca.pem) ;;
            *) fail "refusing to manage unknown builder configuration entry: $name" ;;
        esac
        [[ -f $path && ! -L $path ]] || fail "refusing non-regular builder entry: $name"
    done < <(find "$directory" -mindepth 1 -maxdepth 1 -print0)
}
restore_service_state() {
    local previous_active=$1 previous_enabled=$2 current_active=0 current_enabled=0 failed=0
    systemctl is-active --quiet homekhelper-builder.service && current_active=1 || true
    systemctl is-enabled --quiet homekhelper-builder.service && current_enabled=1 || true
    if ((current_active != previous_active)); then
        if ((previous_active)); then systemctl start homekhelper-builder.service || failed=1
        else systemctl stop homekhelper-builder.service || failed=1; fi
    fi
    if ((current_enabled != previous_enabled)); then
        if ((previous_enabled)); then systemctl enable homekhelper-builder.service || failed=1
        else systemctl disable homekhelper-builder.service || failed=1; fi
    fi
    current_active=0
    current_enabled=0
    systemctl is-active --quiet homekhelper-builder.service && current_active=1 || true
    systemctl is-enabled --quiet homekhelper-builder.service && current_enabled=1 || true
    ((current_active == previous_active && current_enabled == previous_enabled)) || failed=1
    return "$failed"
}
builder_failure() {
    local message=$1 previous_active=$2 previous_enabled=$3
    if restore_service_state "$previous_active" "$previous_enabled"; then
        fail "$message; previous service state was restored"
    fi
    fail "$message; could not restore the previous service state"
}

[[ $# -ge 1 ]] || usage
mode=$1
shift
case "$mode" in
    server-enable)
        need_root
        validate_server_configuration
        command -v systemctl >/dev/null || fail 'systemd is required'
        [[ -x /usr/bin/corec ]] || fail '/usr/bin/corec is not installed'
        previous_active=0
        previous_enabled=0
        systemctl is-active --quiet homekhelper-builder.service && previous_active=1 || true
        systemctl is-enabled --quiet homekhelper-builder.service && previous_enabled=1 || true
        systemctl daemon-reload || builder_failure 'systemd could not reload the builder unit' "$previous_active" "$previous_enabled"
        systemctl enable --now homekhelper-builder.service || builder_failure 'builder service did not start' "$previous_active" "$previous_enabled"
        ((previous_active == 0)) || systemctl restart homekhelper-builder.service \
            || builder_failure 'builder service could not restart' "$previous_active" "$previous_enabled"
        systemctl is-enabled --quiet homekhelper-builder.service \
            || builder_failure 'builder service did not become enabled' "$previous_active" "$previous_enabled"
        systemctl is-active --quiet homekhelper-builder.service \
            || builder_failure 'builder service did not become active' "$previous_active" "$previous_enabled"
        builder_service_health_check \
            || builder_failure 'builder service did not return a ready health response' "$previous_active" "$previous_enabled"
        printf '%s\n' 'Builder service: active and healthy (loopback 127.0.0.1:9444); plugin payloads are checked against GitHub Release digests.'
        ;;
    server-disable)
        need_root
        command -v systemctl >/dev/null || fail 'systemd is required'
        previous_active=0
        previous_enabled=0
        systemctl is-active --quiet homekhelper-builder.service && previous_active=1 || true
        systemctl is-enabled --quiet homekhelper-builder.service && previous_enabled=1 || true
        systemctl disable --now homekhelper-builder.service \
            || builder_failure 'builder service did not stop and disable' "$previous_active" "$previous_enabled"
        if systemctl is-active --quiet homekhelper-builder.service \
            || systemctl is-enabled --quiet homekhelper-builder.service; then
            builder_failure 'builder service remains active or enabled' "$previous_active" "$previous_enabled"
        fi
        printf '%s\n' 'Builder service: disabled and stopped; configuration, token, state, and cache were preserved.'
        ;;
    server)
        need_root
        catalog_url=''
        base_generation=''
        registry_ca_certificate=''
        while (($#)); do
            case "$1" in
                --catalog-url) (($# >= 2)) || usage; catalog_url=$2; shift 2 ;;
                --base-generation) (($# >= 2)) || usage; base_generation=$2; shift 2 ;;
                --registry-ca-certificate) (($# >= 2)) || usage; registry_ca_certificate=$2; shift 2 ;;
                *) usage ;;
            esac
        done
        validate_catalog_url "$catalog_url"
        validate_optional_ca "$registry_ca_certificate"
        [[ $base_generation == /* && -d $base_generation && ! -L $base_generation ]] \
            || fail 'base generation must be an absolute real directory'
        command -v systemctl >/dev/null || fail 'systemd is required'
        command -v runuser >/dev/null || fail 'runuser is required'
        command -v openssl >/dev/null || fail 'openssl is required to create the builder bearer token'
        [[ -x /usr/bin/corec ]] || fail '/usr/bin/corec is not installed'
        id --user homekhelper-builder >/dev/null 2>&1 || fail 'install HomeKhelper before configuring the builder'
        ! systemctl is-active --quiet homekhelper-builder.service \
            || fail 'builder service is already active; disable it and inspect existing configuration'
        ! systemctl is-enabled --quiet homekhelper-builder.service \
            || fail 'builder service is already enabled; disable it and inspect existing configuration'
        [[ ! -e /etc/homekhelper-builder && ! -L /etc/homekhelper-builder ]] \
            || fail 'builder configuration already exists; preserve it and inspect before reconfiguration'
        if [[ -e /var/lib/homekhelper-builder || -L /var/lib/homekhelper-builder ]]; then
            [[ -d /var/lib/homekhelper-builder && ! -L /var/lib/homekhelper-builder \
                && $(stat --format '%U:%G:%a' -- /var/lib/homekhelper-builder) == homekhelper-builder:homekhelper-builder:700 ]] \
                || fail 'existing builder state directory is not a private service-owned directory'
        fi
        if [[ -e /var/cache/homekhelper-builder || -L /var/cache/homekhelper-builder ]]; then
            [[ -d /var/cache/homekhelper-builder && ! -L /var/cache/homekhelper-builder \
                && $(stat --format '%U:%G:%a' -- /var/cache/homekhelper-builder) == root:root:755 ]] \
                || fail 'existing builder cache root is not the expected real root-owned directory'
        fi
        if [[ -e /var/cache/homekhelper-builder/bases || -L /var/cache/homekhelper-builder/bases ]]; then
            [[ -d /var/cache/homekhelper-builder/bases && ! -L /var/cache/homekhelper-builder/bases \
                && $(stat --format '%U:%G:%a' -- /var/cache/homekhelper-builder/bases) == homekhelper-builder:homekhelper-builder:700 ]] \
                || fail 'existing builder base cache is not a private service-owned directory'
        fi
        verified=$(/usr/bin/corec verify "$base_generation") \
            || fail 'base generation failed payload and target verification'
        base_id=${verified##* }
        [[ $base_id =~ ^[0-9a-fA-F-]{36}$ ]] || fail 'corec returned an invalid base generation ID'
        if [[ -n $registry_ca_certificate ]]; then
            registry_ca_owner=$(stat --format '%u' -- "$registry_ca_certificate")
            registry_ca_mode=$(stat --format '%a' -- "$registry_ca_certificate")
            [[ $registry_ca_owner == 0 && $registry_ca_mode =~ ^[0-7]+$ \
                && $((8#$registry_ca_mode & 022)) == 0 ]] \
                || fail 'private registry CA must be root-owned and not group/world-writable'
        fi

        config_created=0
        cache_root_created=0
        cache_bases_created=0
        service_started=0
        stage=$(mktemp -d /var/tmp/homekhelper-builder-setup.XXXXXXXX)
        chmod 0700 "$stage"
        cleanup_server_setup() {
            local status=$?
            rm -rf -- "$stage"
            if ((status != 0)); then
                if ((service_started)); then systemctl disable --now homekhelper-builder.service >/dev/null 2>&1 || true; fi
                if ((config_created)); then rm -rf -- /etc/homekhelper-builder; fi
                # Imported bases are immutable and may be useful for recovery, so retain the cache
                # if setup failed after import rather than recursively deleting state.
                if ((cache_bases_created)) && [[ -d /var/cache/homekhelper-builder/bases ]] \
                    && ! find /var/cache/homekhelper-builder/bases -mindepth 1 -print -quit | grep --quiet .; then
                    rmdir /var/cache/homekhelper-builder/bases 2>/dev/null || true
                fi
                if ((cache_root_created)) && [[ -d /var/cache/homekhelper-builder ]] \
                    && ! find /var/cache/homekhelper-builder -mindepth 1 -print -quit | grep --quiet .; then
                    rmdir /var/cache/homekhelper-builder 2>/dev/null || true
                fi
            fi
            exit "$status"
        }
        trap cleanup_server_setup EXIT

        if [[ ! -d /var/cache/homekhelper-builder ]]; then
            install --directory --owner root --group root --mode 0755 /var/cache/homekhelper-builder
            cache_root_created=1
        fi
        if [[ ! -d /var/cache/homekhelper-builder/bases ]]; then
            install --directory --owner homekhelper-builder --group homekhelper-builder --mode 0700 \
                /var/cache/homekhelper-builder/bases
            cache_bases_created=1
        fi
        install --directory --owner root --group homekhelper-builder --mode 0750 /etc/homekhelper-builder
        config_created=1
        token=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
        [[ $token =~ ^[A-Za-z0-9_-]{43}$ ]] || fail 'secure token generation failed'
        install --owner homekhelper-builder --group homekhelper-builder --mode 0600 /dev/null "$stage/auth.token"
        printf '%s\n' "$token" > "$stage/auth.token"
        unset token
        runuser --user homekhelper-builder -- /usr/bin/corec builder-import-base "$base_generation" \
            --base-cache /var/cache/homekhelper-builder/bases
        if [[ -n $registry_ca_certificate ]]; then
            install --owner root --group homekhelper-builder --mode 0640 \
                "$registry_ca_certificate" /etc/homekhelper-builder/registry-ca.pem
        fi
        install --owner homekhelper-builder --group homekhelper-builder --mode 0600 \
            "$stage/auth.token" /etc/homekhelper-builder/auth.token
        if [[ -n $registry_ca_certificate ]]; then
            atomic_write /etc/homekhelper-builder/builder.env 0600 root root <<EOF
HOMEKHELPER_BUILDER_REGISTRY_URL=$catalog_url
HOMEKHELPER_BUILDER_AUTH_TOKEN_FILE=/etc/homekhelper-builder/auth.token
HOMEKHELPER_BUILDER_BOOTSTRAP_BASE_GENERATION_ID=$base_id
HOMEKHELPER_BUILDER_REGISTRY_CA_CERTIFICATE=/etc/homekhelper-builder/registry-ca.pem
EOF
        else
            atomic_write /etc/homekhelper-builder/builder.env 0600 root root <<EOF
HOMEKHELPER_BUILDER_REGISTRY_URL=$catalog_url
HOMEKHELPER_BUILDER_AUTH_TOKEN_FILE=/etc/homekhelper-builder/auth.token
HOMEKHELPER_BUILDER_BOOTSTRAP_BASE_GENERATION_ID=$base_id
EOF
        fi
        validate_server_configuration
        systemctl daemon-reload
        service_started=1
        systemctl enable --now homekhelper-builder.service
        systemctl is-active --quiet homekhelper-builder.service \
            || fail 'builder service did not become active; inspect journalctl -u homekhelper-builder.service'
        builder_service_health_check \
            || fail 'builder service did not return a ready loopback health response'
        printf 'Builder service: active (loopback 127.0.0.1:9444)\n'
        printf 'Catalog: %s\n' "$catalog_url"
        printf 'Transfer the bearer token securely from /etc/homekhelper-builder/auth.token to each client host.\n'
        printf '%s\n' 'TLS is provided by the HTTPS reverse proxy; no builder signing key is created.'
        ;;
    client)
        need_root
        endpoint=''
        catalog_url=''
        token_file=''
        ca_certificate=''
        while (($#)); do
            case "$1" in
                --endpoint) (($# >= 2)) || usage; endpoint=$2; shift 2 ;;
                --catalog-url) (($# >= 2)) || usage; catalog_url=$2; shift 2 ;;
                --token-file) (($# >= 2)) || usage; token_file=$2; shift 2 ;;
                --ca-certificate) (($# >= 2)) || usage; ca_certificate=$2; shift 2 ;;
                *) usage ;;
            esac
        done
        validate_https_url "$endpoint"
        validate_catalog_url "$catalog_url"
        validate_token_file "$token_file"
        validate_optional_ca "$ca_certificate"
        [[ -x /usr/bin/homekhelperd ]] || fail 'install HomeKhelper before configuring a builder client'
        id --user homekhelper >/dev/null 2>&1 || fail 'HomeKhelper service account is missing'
        [[ -d /etc/homekhelper && ! -L /etc/homekhelper ]] \
            || fail '/etc/homekhelper must be a real configuration directory'
        for path in builder-client.env builder.token builder-ca.pem builder-catalog.snapshot.json; do
            [[ ! -e /etc/homekhelper/$path && ! -L /etc/homekhelper/$path ]] \
                || fail "builder client is already configured; preserve existing file: $path"
        done
        command -v systemctl >/dev/null || fail 'systemd is required'
        command -v sha256sum >/dev/null || fail 'sha256sum is required'
        [[ -x /usr/bin/corec ]] || fail 'install corec before configuring a plugin builder client'
        stage=$(mktemp -d /etc/homekhelper/.builder-client-setup.XXXXXXXX)
        chmod 0700 "$stage"
        client_complete=0
        cleanup_client_setup() {
            local status=$?
            if ((client_complete == 0)); then
                rm -f -- /etc/homekhelper/builder-client.env /etc/homekhelper/builder.token \
                    /etc/homekhelper/builder-ca.pem /etc/homekhelper/builder-catalog.snapshot.json
                systemctl daemon-reload >/dev/null 2>&1 || true
                systemctl restart homekhelperd.service >/dev/null 2>&1 || true
            fi
            rm -rf -- "$stage"
            exit "$status"
        }
        trap cleanup_client_setup EXIT
        /usr/bin/corec verify-plugin-catalog --index-url "$catalog_url" \
            --snapshot "$stage/builder-catalog.snapshot.json"
        snapshot_owner=$(stat --format '%U:%G:%a' -- "$stage/builder-catalog.snapshot.json")
        [[ $snapshot_owner == root:root:600 ]] \
            || fail 'verified catalog snapshot is not a private root-owned regular file'
        catalog_sha256=$(sha256sum -- "$stage/builder-catalog.snapshot.json")
        catalog_sha256=${catalog_sha256%% *}
        [[ $catalog_sha256 =~ ^[0-9a-f]{64}$ ]] || fail 'catalog snapshot SHA-256 is invalid'
        install --owner homekhelper --group homekhelper --mode 0600 "$token_file" "$stage/builder.token"
        if [[ -n $ca_certificate ]]; then
            install --owner root --group root --mode 0644 "$ca_certificate" "$stage/builder-ca.pem"
            atomic_write "$stage/builder-client.env" 0600 root root <<EOF
HOMEKHELPER_PLUGIN_BUILDER_URL=$endpoint
HOMEKHELPER_PLUGIN_BUILDER_CATALOG_URL=$catalog_url
HOMEKHELPER_PLUGIN_BUILDER_CATALOG_SHA256=$catalog_sha256
HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token
HOMEKHELPER_PLUGIN_BUILDER_CA_CERTIFICATE=/etc/homekhelper/builder-ca.pem
EOF
        else
            atomic_write "$stage/builder-client.env" 0600 root root <<EOF
HOMEKHELPER_PLUGIN_BUILDER_URL=$endpoint
HOMEKHELPER_PLUGIN_BUILDER_CATALOG_URL=$catalog_url
HOMEKHELPER_PLUGIN_BUILDER_CATALOG_SHA256=$catalog_sha256
HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token
EOF
        fi
        mv -- "$stage/builder.token" /etc/homekhelper/builder.token
        mv -- "$stage/builder-catalog.snapshot.json" /etc/homekhelper/builder-catalog.snapshot.json
        if [[ -n $ca_certificate ]]; then mv -- "$stage/builder-ca.pem" /etc/homekhelper/builder-ca.pem; fi
        mv -- "$stage/builder-client.env" /etc/homekhelper/builder-client.env
        systemctl daemon-reload
        systemctl restart homekhelperd.service
        systemctl is-active --quiet homekhelperd.service \
            || fail 'daemon did not become active after builder configuration'
        client_complete=1
        printf 'GitHub-digest-verified plugin builder client configured: %s\n' "$endpoint"
        printf 'Pinned catalog: %s\n' "$catalog_url"
        printf 'Root-owned catalog snapshot SHA-256: %s\n' "$catalog_sha256"
        ;;
    client-refresh-catalog)
        need_root
        catalog_url=''
        while (($#)); do
            case "$1" in
                --catalog-url) (($# >= 2)) || usage; catalog_url=$2; shift 2 ;;
                *) usage ;;
            esac
        done
        validate_catalog_url "$catalog_url"
        client_directory=/etc/homekhelper
        env_file=$client_directory/builder-client.env
        snapshot_file=$client_directory/builder-catalog.snapshot.json
        [[ -d $client_directory && ! -L $client_directory \
            && -f $env_file && ! -L $env_file \
            && $(stat --format '%U:%G:%a' -- "$env_file") == root:root:600 \
            && -f $snapshot_file && ! -L $snapshot_file \
            && $(stat --format '%U:%G:%a' -- "$snapshot_file") == root:root:600 ]] \
            || fail 'configured root-owned builder client and catalog snapshot are required'
        command -v systemctl >/dev/null || fail 'systemd is required'
        command -v sha256sum >/dev/null || fail 'sha256sum is required'
        [[ -x /usr/bin/corec ]] || fail 'corec is required to verify the catalog snapshot'
        mapfile -t lines < "$env_file"
        [[ ${#lines[@]} == 4 || ${#lines[@]} == 5 ]] \
            || fail 'builder client environment has an unexpected layout; preserve and inspect it'
        [[ ${lines[0]} == HOMEKHELPER_PLUGIN_BUILDER_URL=* \
            && ${lines[1]} == HOMEKHELPER_PLUGIN_BUILDER_CATALOG_URL=* \
            && ${lines[2]} == HOMEKHELPER_PLUGIN_BUILDER_CATALOG_SHA256=* \
            && ${lines[3]} == HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token ]] \
            || fail 'builder client configuration is not the current managed layout'
        endpoint=${lines[0]#*=}
        validate_https_url "$endpoint"
        old_catalog_digest=${lines[2]#*=}
        [[ $old_catalog_digest =~ ^[0-9a-f]{64}$ ]] || fail 'configured catalog digest is invalid'
        [[ $(sha256sum -- "$snapshot_file" | cut -d' ' -f1) == "$old_catalog_digest" ]] \
            || fail 'configured catalog snapshot does not match its stored SHA-256'
        ca_line=''
        if ((${#lines[@]} == 5)); then
            [[ ${lines[4]} == HOMEKHELPER_PLUGIN_BUILDER_CA_CERTIFICATE=/etc/homekhelper/builder-ca.pem ]] \
                || fail 'builder CA configuration is not a managed file'
            [[ -f $client_directory/builder-ca.pem && ! -L $client_directory/builder-ca.pem \
                && $(stat --format '%U:%G:%a' -- "$client_directory/builder-ca.pem") == root:root:644 ]] \
                || fail 'configured builder CA is missing or unsafe'
            ca_line=${lines[4]}
        fi
        stage=$(mktemp -d "$client_directory/.builder-catalog-refresh.XXXXXXXX")
        chmod 0700 "$stage"
        cleanup_catalog_refresh() {
            local status=$?
            rm -rf -- "$stage"
            exit "$status"
        }
        trap cleanup_catalog_refresh EXIT
        /usr/bin/corec verify-plugin-catalog --index-url "$catalog_url" \
            --snapshot "$stage/builder-catalog.snapshot.json"
        snapshot_owner=$(stat --format '%U:%G:%a' -- "$stage/builder-catalog.snapshot.json")
        [[ $snapshot_owner == root:root:600 ]] \
            || fail 'refreshed catalog snapshot is not a private root-owned regular file'
        catalog_sha256=$(sha256sum -- "$stage/builder-catalog.snapshot.json")
        catalog_sha256=${catalog_sha256%% *}
        [[ $catalog_sha256 =~ ^[0-9a-f]{64}$ ]] || fail 'refreshed catalog SHA-256 is invalid'
        if [[ -n $ca_line ]]; then
            atomic_write "$stage/builder-client.env" 0600 root root <<EOF
HOMEKHELPER_PLUGIN_BUILDER_URL=$endpoint
HOMEKHELPER_PLUGIN_BUILDER_CATALOG_URL=$catalog_url
HOMEKHELPER_PLUGIN_BUILDER_CATALOG_SHA256=$catalog_sha256
HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token
$ca_line
EOF
        else
            atomic_write "$stage/builder-client.env" 0600 root root <<EOF
HOMEKHELPER_PLUGIN_BUILDER_URL=$endpoint
HOMEKHELPER_PLUGIN_BUILDER_CATALOG_URL=$catalog_url
HOMEKHELPER_PLUGIN_BUILDER_CATALOG_SHA256=$catalog_sha256
HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token
EOF
        fi
        atomic_replace "$snapshot_file" 0600 root root < "$stage/builder-catalog.snapshot.json"
        atomic_replace "$env_file" 0600 root root < "$stage/builder-client.env"
        rm -rf -- "$stage"
        systemctl restart homekhelperd.service
        systemctl is-active --quiet homekhelperd.service \
            || fail 'daemon did not become active after catalog refresh'
        printf 'Root-pinned plugin catalog refreshed: %s\n' "$catalog_url"
        printf 'Catalog SHA-256: %s\n' "$catalog_sha256"
        ;;
    client-remove)
        need_root
        client_directory=/etc/homekhelper
        env_file=$client_directory/builder-client.env
        [[ -d $client_directory && ! -L $client_directory \
            && -f $env_file && ! -L $env_file \
            && $(stat --format '%U:%G:%a' -- "$env_file") == root:root:600 ]] \
            || fail 'managed builder client environment is missing or unsafe'
        mapfile -t lines < "$env_file"
        [[ ${#lines[@]} == 2 || ${#lines[@]} == 3 || ${#lines[@]} == 4 || ${#lines[@]} == 5 ]] \
            || fail 'builder client environment has an unexpected format; preserve and inspect it'
        [[ ${lines[0]} == HOMEKHELPER_PLUGIN_BUILDER_URL=* ]] || fail 'builder endpoint is not managed'
        validate_https_url "${lines[0]#*=}"
        index=1
        legacy_key=0
        has_catalog=0
        has_catalog_digest=0
        if [[ ${lines[$index]} == HOMEKHELPER_PLUGIN_BUILDER_CATALOG_URL=* ]]; then
            validate_catalog_url "${lines[$index]#*=}"
            has_catalog=1
            ((index += 1))
        fi
        if ((index < ${#lines[@]})) && [[ ${lines[$index]} == HOMEKHELPER_PLUGIN_BUILDER_CATALOG_SHA256=* ]]; then
            catalog_digest=${lines[$index]#*=}
            [[ $catalog_digest =~ ^[0-9a-f]{64}$ ]] || fail 'builder catalog SHA-256 is invalid'
            has_catalog_digest=1
            ((index += 1))
        fi
        if [[ ${lines[$index]} == HOMEKHELPER_PLUGIN_BUILDER_PUBLIC_KEY=/etc/homekhelper/builder-response.pub ]]; then
            legacy_key=1
            ((index += 1))
        fi
        [[ ${lines[$index]} == HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token ]] \
            || fail 'builder token setting is not managed'
        ((index += 1))
        if ((!has_catalog && !legacy_key)); then
            fail 'builder client configuration has no pinned catalog URL and is not a recognized legacy layout'
        fi
        if ((has_catalog_digest)); then
            [[ -f $client_directory/builder-catalog.snapshot.json \
                && ! -L $client_directory/builder-catalog.snapshot.json \
                && $(stat --format '%U:%G:%a' -- "$client_directory/builder-catalog.snapshot.json") == root:root:600 \
                && $(sha256sum -- "$client_directory/builder-catalog.snapshot.json" | cut -d' ' -f1) == "$catalog_digest" ]] \
                || fail 'root-owned plugin catalog snapshot is missing, unsafe, or has the wrong digest'
        elif [[ -e $client_directory/builder-catalog.snapshot.json || -L $client_directory/builder-catalog.snapshot.json ]]; then
            fail 'an unconfigured catalog snapshot exists; preserve and inspect it'
        fi
        has_ca=0
        if ((index < ${#lines[@]})); then
            [[ ${lines[$index]} == HOMEKHELPER_PLUGIN_BUILDER_CA_CERTIFICATE=/etc/homekhelper/builder-ca.pem ]] \
                || fail 'builder CA setting is not managed'
            has_ca=1
            ((index += 1))
        fi
        ((index == ${#lines[@]})) || fail 'builder client environment contains unsupported settings'
        [[ -f $client_directory/builder.token && ! -L $client_directory/builder.token \
            && $(stat --format '%U:%G:%a' -- "$client_directory/builder.token") == homekhelper:homekhelper:600 ]] \
            || fail 'managed builder token is missing or unsafe'
        if ((legacy_key)); then
            [[ -f $client_directory/builder-response.pub && ! -L $client_directory/builder-response.pub \
                && $(stat --format '%U:%G:%a' -- "$client_directory/builder-response.pub") == root:root:644 ]] \
                || fail 'legacy managed builder response key is missing or unsafe'
        elif [[ -e $client_directory/builder-response.pub || -L $client_directory/builder-response.pub ]]; then
            fail 'an unconfigured legacy response key exists; preserve and inspect it'
        fi
        if ((has_ca)); then
            [[ -f $client_directory/builder-ca.pem && ! -L $client_directory/builder-ca.pem \
                && $(stat --format '%U:%G:%a' -- "$client_directory/builder-ca.pem") == root:root:644 ]] \
                || fail 'managed builder CA is missing or unsafe'
        elif [[ -e $client_directory/builder-ca.pem || -L $client_directory/builder-ca.pem ]]; then
            fail 'an unconfigured builder CA exists; preserve and inspect it'
        fi
        command -v systemctl >/dev/null || fail 'systemd is required'
        backup=$(mktemp -d "$client_directory/.builder-client-remove.XXXXXXXX")
        chmod 0700 "$backup"
        client_remove_complete=0
        cleanup_client_remove() {
            local status=$? restore_failed=0 name
            if ((client_remove_complete == 0)); then
                for name in builder-client.env builder.token builder-response.pub builder-ca.pem builder-catalog.snapshot.json; do
                    if [[ -e $backup/$name || -L $backup/$name ]]; then
                        if [[ -e $client_directory/$name || -L $client_directory/$name ]]; then
                            restore_failed=1
                        elif ! mv -- "$backup/$name" "$client_directory/$name"; then
                            restore_failed=1
                        fi
                    fi
                done
                if ((restore_failed == 0)); then
                    systemctl daemon-reload >/dev/null 2>&1 || restore_failed=1
                    systemctl restart homekhelperd.service >/dev/null 2>&1 || restore_failed=1
                    systemctl is-active --quiet homekhelperd.service || restore_failed=1
                fi
                if ((restore_failed));
                then printf 'Builder-client removal rollback needs recovery; preserved files in %s\n' "$backup" >&2
                else rm -rf -- "$backup"; fi
            fi
            exit "$status"
        }
        trap cleanup_client_remove EXIT
        names=(builder-client.env builder.token)
        ((legacy_key == 0)) || names+=(builder-response.pub)
        ((has_ca == 0)) || names+=(builder-ca.pem)
        ((has_catalog_digest == 0)) || names+=(builder-catalog.snapshot.json)
        for name in "${names[@]}"; do mv -- "$client_directory/$name" "$backup/$name"; done
        systemctl daemon-reload
        systemctl restart homekhelperd.service
        systemctl is-active --quiet homekhelperd.service \
            || fail 'daemon failed to restart after removing builder configuration'
        client_remove_complete=1
        rm -rf -- "$backup"
        printf '%s\n' 'Plugin builder client removed; daemon restarted without builder access.'
        ;;
    *) usage ;;
esac
