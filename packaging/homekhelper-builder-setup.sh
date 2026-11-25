#!/usr/bin/env bash
# Explicitly configure either the optional Linux builder service or its daemon-side client.
set -Eeuo pipefail
umask 077

fail() { printf 'HomeKhelper builder setup: %s\n' "$1" >&2; exit 1; }
usage() {
    cat >&2 <<'USAGE'
Usage:
  sudo packaging/homekhelper-builder-setup.sh server \
    --registry-url HTTPS_URL --registry-key PUBLIC_KEY [--registry-key PUBLIC_KEY ...] \
    --generation-key PRIVATE_KEY --base-generation DIRECTORY [--registry-ca-certificate PEM]
  sudo packaging/homekhelper-builder-setup.sh server-enable
  sudo packaging/homekhelper-builder-setup.sh server-disable
  sudo packaging/homekhelper-builder-setup.sh client \
    --endpoint HTTPS_URL --token-file PRIVATE_TOKEN --response-public-key PUBLIC_KEY \
    [--ca-certificate PEM]
  sudo packaging/homekhelper-builder-setup.sh client-remove

The server command enables only the loopback builder service. Expose it through a reviewed HTTPS
reverse proxy with an explicit client allowlist. The client command is separately opt-in.
USAGE
    exit 2
}

need_root() { [[ $EUID == 0 ]] || fail 'run this command as root'; }
require_private_file() {
    local path=$1 owner mode
    [[ $path == /* && -f $path && ! -L $path ]] || fail "expected an absolute regular file: $path"
    owner=$(stat --format '%u' -- "$path")
    mode=$(stat --format '%a' -- "$path")
    [[ $owner == 0 && $mode =~ ^[0-7]+$ && $((8#$mode & 077)) == 0 ]] \
        || fail "private key must be root-owned and inaccessible to group/others: $path"
}
require_public_file() {
    [[ $1 == /* && -f $1 && ! -L $1 ]] || fail "expected an absolute regular public key file: $1"
}
validate_https_url() {
    python3 - "$1" <<'PY' || fail 'endpoint and registry URL must be HTTPS URLs without credentials, query, or fragment'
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
validate_token_file() {
    local token
    require_private_file "$1"
    token=$(<"$1")
    token=${token%$'\n'}
    [[ $token =~ ^[A-Za-z0-9_-]{43}$ ]] || fail 'token must be a 43-character base64url credential'
}
validate_builder_server_configuration() {
    local directory=/etc/homekhelper-builder path name
    local credential_store=/etc/credstore.encrypted generation_credential response_credential
    [[ -d $directory && ! -L $directory ]] \
        || fail 'builder server configuration directory is missing or is not a real directory'
    [[ $(stat --format='%U:%G:%a' -- "$directory") == root:homekhelper-builder:750 ]] \
        || fail 'builder server configuration directory ownership or permissions are unsafe'
    for name in builder.env auth.token generation.pub response.pub; do
        path="$directory/$name"
        [[ -f $path && ! -L $path ]] \
            || fail "managed builder configuration file is missing or unsafe: $name"
        case "$name" in
            auth.token)
                [[ $(stat --format='%U:%G:%a' -- "$path") == homekhelper-builder:homekhelper-builder:600 ]] \
                    || fail "builder authentication token ownership or permissions are unsafe: $name"
                ;;
            builder.env)
                [[ $(stat --format='%U:%G:%a' -- "$path") == root:root:600 ]] \
                    || fail 'builder environment ownership or permissions are unsafe'
                ;;
            *)
                [[ $(stat --format='%U:%G:%a' -- "$path") == root:root:644 ]] \
                    || fail "builder public key ownership or permissions are unsafe: $name"
                ;;
        esac
    done
    generation_credential=$credential_store/homekhelper-builder-generation.key
    response_credential=$credential_store/homekhelper-builder-response.key
    if [[ -e $generation_credential || -L $generation_credential \
        || -e $response_credential || -L $response_credential ]]; then
        [[ -d $credential_store && ! -L $credential_store ]] \
            || fail 'systemd encrypted credential store must be a real directory'
        for path in "$generation_credential" "$response_credential"; do
            [[ -f $path && ! -L $path \
                && $(stat --format='%U:%G:%a' -- "$path") == root:root:600 ]] \
                || fail "encrypted builder credential ownership or permissions are unsafe: ${path##*/}"
        done
    else
        # Compatibility for builder hosts provisioned by older package versions. Newly configured
        # services never create these plaintext files; the explicit setup command can still
        # restart a pre-existing service until its operator performs key migration.
        for name in generation.key response.key; do
            path=$directory/$name
            [[ -f $path && ! -L $path \
                && $(stat --format='%U:%G:%a' -- "$path") == homekhelper-builder:homekhelper-builder:600 ]] \
                || fail 'builder signing credentials are incomplete or unsafe'
        done
    fi
    local registry_key_count=0
    shopt -s nullglob
    local registry_keys=("$directory"/registry-*.pub)
    shopt -u nullglob
    for path in "${registry_keys[@]}"; do
        name=${path##*/}
        [[ $name =~ ^registry-[1-9][0-9]*\.pub$ && -f $path && ! -L $path ]] \
            || fail "unexpected registry trust key entry: $name"
        [[ $(stat --format='%U:%G:%a' -- "$path") == homekhelper-builder:homekhelper-builder:400 ]] \
            || fail "registry trust key ownership or permissions are unsafe: $name"
        ((registry_key_count += 1))
    done
    ((registry_key_count > 0)) || fail 'builder server has no managed registry trust keys'
    path="$directory/registry-ca.pem"
    if [[ -e $path || -L $path ]]; then
        [[ -f $path && ! -L $path \
            && $(stat --format='%U:%G:%a' -- "$path") == root:homekhelper-builder:640 ]] \
            || fail 'builder registry CA ownership or permissions are unsafe'
    fi
    while IFS= read -r -d '' path; do
        name=${path##*/}
        case "$name" in
            builder.env|generation.key|response.key|auth.token|generation.pub|response.pub|registry-ca.pem|registry-[1-9]*.pub) ;;
            *) fail "refusing to manage unknown builder configuration entry: $name" ;;
        esac
        [[ -f $path && ! -L $path ]] \
            || fail "refusing non-regular builder configuration entry: $name"
    done < <(find "$directory" -mindepth 1 -maxdepth 1 -print0)
}
ensure_builder_host_credential_key() {
    local key=/var/lib/systemd/credential.secret owner mode
    if [[ ! -e $key && ! -L $key ]]; then
        systemd-creds setup >/dev/null \
            || fail 'could not initialize the systemd host credential key'
    fi
    [[ -f $key && ! -L $key ]] \
        || fail 'systemd host credential key is missing or is not a regular file'
    owner=$(stat --format '%U:%G' -- "$key")
    mode=$(stat --format '%a' -- "$key")
    [[ $owner == root:root && $mode =~ ^[0-7]+$ && $((8#$mode & 077)) == 0 ]] \
        || fail 'systemd host credential key must be root-owned and private'
}
migrate_legacy_builder_signing_credentials() {
    local directory=/etc/homekhelper-builder credential_store=/etc/credstore.encrypted
    local generation_key=$directory/generation.key response_key=$directory/response.key
    local generation_credential=$credential_store/homekhelper-builder-generation.key
    local response_credential=$credential_store/homekhelper-builder-response.key
    local stage env_stage

    if [[ ! -e $generation_credential && ! -L $generation_credential \
        && ! -e $response_credential && ! -L $response_credential ]]; then
        command -v systemd-creds >/dev/null \
            || fail 'systemd-creds is required to migrate builder signing credentials'
        ensure_builder_host_credential_key
        stage=$(mktemp -d "$credential_store/.homekhelper-builder-migration.XXXXXXXX")
        chmod 0700 "$stage"
        chown root:root "$stage"
        if ! systemd-creds encrypt --with-key=host --name=homekhelper-builder-generation.key \
            "$generation_key" "$stage/generation.cred" >/dev/null \
            || ! systemd-creds encrypt --with-key=host --name=homekhelper-builder-response.key \
                "$response_key" "$stage/response.cred" >/dev/null; then
            rm -rf -- "$stage"
            fail 'could not encrypt the existing builder signing credentials; plaintext configuration was preserved'
        fi
        chmod 0600 "$stage/generation.cred" "$stage/response.cred"
        # Hard-link publication is atomic and refuses to replace credentials planted by another
        # privileged setup. If the second link fails, remove only the first link made here.
        if ! ln -- "$stage/generation.cred" "$generation_credential"; then
            rm -rf -- "$stage"
            fail 'generation credential already exists or could not be published; inspect the credential store'
        fi
        if ! ln -- "$stage/response.cred" "$response_credential"; then
            rm -f -- "$generation_credential"
            rm -rf -- "$stage"
            fail 'response credential could not be published; the incomplete migration was rolled back'
        fi
        rm -rf -- "$stage"
    fi

    # Old EnvironmentFile entries would override the credential-directory paths from the unit.
    # Remove only those two managed variables and atomically publish the rest of the config.
    if grep --extended-regexp --quiet \
        '^(HOMEKHELPER_BUILDER_GENERATION_SIGNING_KEY|HOMEKHELPER_BUILDER_RESPONSE_SIGNING_KEY)=' \
        "$directory/builder.env"; then
        env_stage=$(mktemp "$directory/.builder.env.migration.XXXXXXXX")
        if ! grep --extended-regexp --invert-match \
            '^(HOMEKHELPER_BUILDER_GENERATION_SIGNING_KEY|HOMEKHELPER_BUILDER_RESPONSE_SIGNING_KEY)=' \
            "$directory/builder.env" > "$env_stage"; then
            rm -f -- "$env_stage"
            fail 'could not remove legacy signing-key overrides from builder.env'
        fi
        chown root:root "$env_stage"
        chmod 0600 "$env_stage"
        sync -f "$env_stage"
        mv -- "$env_stage" "$directory/builder.env"
        sync -f "$directory"
    fi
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
    with open(sys.argv[1], encoding="utf-8") as health_file:
        health = json.load(health_file)
except (OSError, ValueError):
    raise SystemExit(1)
raise SystemExit(0 if health.get("status") == "ready" else 1)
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
restore_builder_service_state() {
    local current_active=0 current_enabled=0 failed=0
    systemctl is-active --quiet homekhelper-builder.service && current_active=1 || true
    systemctl is-enabled --quiet homekhelper-builder.service && current_enabled=1 || true
    if ((current_active != was_active)); then
        if ((was_active == 1)); then
            systemctl start homekhelper-builder.service || failed=1
        else
            systemctl stop homekhelper-builder.service || failed=1
        fi
    fi
    if ((current_enabled != was_enabled)); then
        if ((was_enabled == 1)); then
            systemctl enable homekhelper-builder.service || failed=1
        else
            systemctl disable homekhelper-builder.service || failed=1
        fi
    fi
    current_active=0
    current_enabled=0
    systemctl is-active --quiet homekhelper-builder.service && current_active=1 || true
    systemctl is-enabled --quiet homekhelper-builder.service && current_enabled=1 || true
    ((current_active == was_active && current_enabled == was_enabled)) || failed=1
    return "$failed"
}
builder_enable_failure() {
    local message=$1
    if restore_builder_service_state; then
        fail "$message; previous enable/active state was restored"
    else
        fail "$message; could not restore the previous state; inspect homekhelper-builder.service"
    fi
}
builder_disable_failure() {
    local message=$1
    if restore_builder_service_state; then
        fail "$message; previous enable/active state was restored"
    else
        fail "$message; could not restore the previous state; inspect homekhelper-builder.service"
    fi
}
remove_imported_builder_base_while_locked() {
    python3 - "$1" "$2" <<'PY'
import fcntl
import os
import pwd
import shutil
import stat
import sys
import uuid

cache_path, generation_text = sys.argv[1:]
try:
    generation_id = str(uuid.UUID(generation_text))
except ValueError:
    raise SystemExit("refusing cleanup: imported generation ID is invalid")

cache_metadata = os.lstat(cache_path)
builder = pwd.getpwnam("homekhelper-builder")
if not stat.S_ISDIR(cache_metadata.st_mode) or stat.S_ISLNK(cache_metadata.st_mode):
    raise SystemExit("refusing cleanup: builder cache is not a real directory")
if cache_metadata.st_uid != builder.pw_uid or cache_metadata.st_mode & 0o077:
    raise SystemExit("refusing cleanup: builder cache ownership or permissions changed")

lock_path = os.path.join(cache_path, ".homekhelper-base-import.lock")
lock_fd = os.open(lock_path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
lock_metadata = os.fstat(lock_fd)
if (
    not stat.S_ISREG(lock_metadata.st_mode)
    or lock_metadata.st_uid != builder.pw_uid
    or lock_metadata.st_gid != builder.pw_gid
    or stat.S_IMODE(lock_metadata.st_mode) != 0o600
):
    raise SystemExit("refusing cleanup: base import lock ownership or permissions changed")

try:
    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    raise SystemExit("builder base cache is busy; preserving the imported generation")

directory_fd = os.open(cache_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
target = os.path.join(cache_path, generation_id)
try:
    target_metadata = os.lstat(target)
except FileNotFoundError:
    pass
else:
    if not stat.S_ISDIR(target_metadata.st_mode) or stat.S_ISLNK(target_metadata.st_mode):
        raise SystemExit("refusing cleanup: imported generation path is not a real directory")
    shutil.rmtree(target)
    os.fsync(directory_fd)
PY
}
atomic_write() {
    local destination=$1 mode=$2 owner=$3 group=$4
    local temporary="${destination}.tmp.$$"
    [[ ! -e $destination && ! -L $destination ]] || fail "refusing to replace existing configuration: $destination"
    cat > "$temporary"
    chmod "$mode" "$temporary"
    chown "$owner:$group" "$temporary"
    sync -f "$temporary"
    mv -- "$temporary" "$destination"
    sync -f "$(dirname -- "$destination")"
}

[[ $# -ge 1 ]] || usage
mode=$1
shift
case "$mode" in
    server-enable)
        need_root
        validate_builder_server_configuration
        command -v systemctl >/dev/null || fail 'systemd is required'
        [[ -x /usr/bin/corec ]] || fail '/usr/bin/corec is not installed'
        migrate_legacy_builder_signing_credentials
        validate_builder_server_configuration
        was_active=0
        was_enabled=0
        if systemctl is-active --quiet homekhelper-builder.service; then was_active=1; fi
        if systemctl is-enabled --quiet homekhelper-builder.service; then was_enabled=1; fi
        if ! systemctl daemon-reload; then
            builder_enable_failure 'systemd could not reload the builder credential unit'
        fi
        if ! systemctl enable --now homekhelper-builder.service; then
            builder_enable_failure 'systemctl enable --now failed'
        fi
        # `enable --now` does not restart a service that was already active. Restart it after
        # reloading the unit so an upgraded legacy service actually consumes the encrypted
        # credentials before its plaintext compatibility files are removed.
        if ((was_active == 1)) && ! systemctl restart homekhelper-builder.service; then
            builder_enable_failure 'builder service could not restart with encrypted credentials'
        fi
        if ! systemctl is-enabled --quiet homekhelper-builder.service; then
            builder_enable_failure 'builder service did not become enabled'
        fi
        if ! systemctl is-active --quiet homekhelper-builder.service; then
            builder_enable_failure 'builder service did not become active'
        fi
        if ! builder_service_health_check; then
            builder_enable_failure 'builder service did not return a ready loopback health response'
        fi
        # Once the service is running from systemd's private credential directory, discard the
        # legacy plaintext files. A failed startup keeps them for recovery and a retry.
        if [[ -f /etc/homekhelper-builder/generation.key \
            && ! -L /etc/homekhelper-builder/generation.key \
            && -f /etc/homekhelper-builder/response.key \
            && ! -L /etc/homekhelper-builder/response.key ]]; then
            rm -f -- /etc/homekhelper-builder/generation.key \
                /etc/homekhelper-builder/response.key
            sync -f /etc/homekhelper-builder
        fi
        printf '%s\n' 'Builder service: active and healthy (loopback 127.0.0.1:9444).'
        ;;
    server-disable)
        need_root
        command -v systemctl >/dev/null || fail 'systemd is required'
        was_active=0
        was_enabled=0
        if systemctl is-active --quiet homekhelper-builder.service; then was_active=1; fi
        if systemctl is-enabled --quiet homekhelper-builder.service; then was_enabled=1; fi
        if ! systemctl disable --now homekhelper-builder.service; then
            builder_disable_failure 'systemctl disable --now failed'
        fi
        if systemctl is-active --quiet homekhelper-builder.service; then
            builder_disable_failure 'builder service remains active; configuration was preserved'
        fi
        if systemctl is-enabled --quiet homekhelper-builder.service; then
            builder_disable_failure 'builder service remains enabled; configuration was preserved'
        fi
        printf '%s\n' 'Builder service: disabled and stopped; signing keys, state, and base cache were preserved.'
        ;;
    server)
        need_root
        registry_url=''
        generation_key=''
        base_generation=''
        registry_ca_certificate=''
        registry_keys=()
        while (($#)); do
            case "$1" in
                --registry-url) (($# >= 2)) || usage; registry_url=$2; shift 2 ;;
                --registry-key) (($# >= 2)) || usage; registry_keys+=("$2"); shift 2 ;;
                --generation-key) (($# >= 2)) || usage; generation_key=$2; shift 2 ;;
                --base-generation) (($# >= 2)) || usage; base_generation=$2; shift 2 ;;
                --registry-ca-certificate) (($# >= 2)) || usage; registry_ca_certificate=$2; shift 2 ;;
                *) usage ;;
            esac
        done
        validate_https_url "$registry_url"
        [[ ${#registry_keys[@]} -gt 0 ]] || usage
        require_private_file "$generation_key"
        command -v systemd-creds >/dev/null \
            || fail 'systemd-creds is required to protect builder signing keys at rest'
        if [[ -n $registry_ca_certificate ]]; then
            require_public_file "$registry_ca_certificate"
            registry_ca_owner=$(stat --format '%u' -- "$registry_ca_certificate")
            registry_ca_mode=$(stat --format '%a' -- "$registry_ca_certificate")
            [[ $registry_ca_owner == 0 && $registry_ca_mode =~ ^[0-7]+$ \
                && $((8#$registry_ca_mode & 022)) == 0 ]] \
                || fail 'private registry CA certificate must be root-owned and not group/world-writable'
        fi
        [[ $base_generation == /* && -d $base_generation && ! -L $base_generation ]] \
            || fail 'base generation must be an absolute real directory'
        command -v systemctl >/dev/null || fail 'systemd is required'
        command -v runuser >/dev/null || fail 'runuser is required'
        [[ -x /usr/bin/corec ]] || fail '/usr/bin/corec is not installed'
        id --user homekhelper-builder >/dev/null 2>&1 || fail 'install HomeKhelper before configuring the builder'
        if systemctl is-active --quiet homekhelper-builder.service; then
            fail 'builder service is already active without a fresh bootstrap; inspect it before retrying'
        fi
        if systemctl is-enabled --quiet homekhelper-builder.service; then
            fail 'builder service is already enabled without a fresh bootstrap; inspect it before retrying'
        fi
        builder_state_directory=/var/lib/homekhelper-builder
        [[ ! -e $builder_state_directory && ! -L $builder_state_directory ]] \
            || fail 'builder state directory already exists; preserve it and inspect the previous setup before retrying'
        builder_state_directory_initially_absent=1

        builder_directory=/etc/homekhelper-builder
        [[ ! -e $builder_directory && ! -L $builder_directory ]] \
            || fail 'builder is already configured; preserve the existing keys and use the documented rotation flow'
        credential_store=/etc/credstore.encrypted
        generation_credential=$credential_store/homekhelper-builder-generation.key
        response_credential=$credential_store/homekhelper-builder-response.key
        [[ ! -e $generation_credential && ! -L $generation_credential \
            && ! -e $response_credential && ! -L $response_credential ]] \
            || fail 'HomeKhelper builder credentials already exist in the system credential store'
        [[ ! -L /var/cache/homekhelper-builder \
            && ! -L /var/cache/homekhelper-builder/bases ]] \
            || fail 'builder cache paths must not be symbolic links'

        builder_setup_complete=0
        builder_directory_created=0
        builder_cache_root_created=0
        builder_base_cache_created=0
        credential_store_created=0
        generation_credential_created=0
        response_credential_created=0
        builder_service_activation_attempted=0
        imported_base_id=''
        stage=''
        builder_setup_cleanup() {
            local status=$?
            local cleanup_safe=1
            if [[ -n ${stage:-} && -e $stage ]]; then
                rm -rf -- "$stage" || printf 'HomeKhelper builder setup: could not remove staging directory %s\n' "$stage" >&2
            fi
            if [[ ${builder_setup_complete:-0} != 1 ]]; then
                if [[ ${builder_service_activation_attempted:-0} == 1 ]]; then
                    systemctl disable --now homekhelper-builder.service >/dev/null 2>&1 || true
                    systemctl daemon-reload >/dev/null 2>&1 || true
                    if systemctl is-active --quiet homekhelper-builder.service \
                        || systemctl is-enabled --quiet homekhelper-builder.service; then
                        cleanup_safe=0
                        printf 'HomeKhelper builder setup: service is still active or enabled; preserving its configuration for recovery\n' >&2
                    fi
                fi
                if [[ $cleanup_safe == 1 ]]; then
                    if [[ -n ${imported_base_id:-} ]]; then
                        if ! remove_imported_builder_base_while_locked \
                            /var/cache/homekhelper-builder/bases "$imported_base_id"; then
                            printf 'HomeKhelper builder setup: preserving imported base %s because its cache lock could not be acquired safely\n' \
                                "$imported_base_id" >&2
                        fi
                    fi
                    if [[ ${builder_directory_created:-0} == 1 ]]; then
                        rm -rf -- "$builder_directory" \
                            || printf 'HomeKhelper builder setup: could not remove configuration directory %s\n' "$builder_directory" >&2
                    fi
                    if [[ ${generation_credential_created:-0} == 1 ]]; then
                        rm -f -- "$generation_credential" || cleanup_safe=0
                    fi
                    if [[ ${response_credential_created:-0} == 1 ]]; then
                        rm -f -- "$response_credential" || cleanup_safe=0
                    fi
                    if [[ ${credential_store_created:-0} == 1 ]]; then
                        rmdir -- "$credential_store" 2>/dev/null || true
                    fi
                    if [[ ${builder_service_activation_attempted:-0} == 1 \
                        && ${builder_state_directory_initially_absent:-0} == 1 ]]; then
                        rm -rf -- "$builder_state_directory" \
                            || printf 'HomeKhelper builder setup: could not remove state directory %s\n' "$builder_state_directory" >&2
                    fi
                    if [[ ${builder_base_cache_created:-0} == 1 ]]; then
                        if [[ -e /var/cache/homekhelper-builder/bases/.homekhelper-base-import.lock \
                            || -L /var/cache/homekhelper-builder/bases/.homekhelper-base-import.lock ]]; then
                            printf '%s\n' 'HomeKhelper builder setup: retaining the persistent import lock and its cache directory for safe future imports' >&2
                        else
                            rmdir /var/cache/homekhelper-builder/bases 2>/dev/null || true
                        fi
                    fi
                    if [[ ${builder_cache_root_created:-0} == 1 ]]; then
                        if [[ ! -e /var/cache/homekhelper-builder/bases \
                            && ! -L /var/cache/homekhelper-builder/bases ]]; then
                            rmdir /var/cache/homekhelper-builder 2>/dev/null || true
                        fi
                    fi
                fi
            fi
            exit "$status"
        }
        trap builder_setup_cleanup EXIT

        if [[ ! -e $credential_store && ! -L $credential_store ]]; then
            mkdir -- "$credential_store"
            credential_store_created=1
            chown root:root "$credential_store"
            chmod 0755 "$credential_store"
        else
            [[ -d $credential_store && ! -L $credential_store \
                && $(stat --format='%U:%G' -- "$credential_store") == root:root ]] \
                || fail 'systemd encrypted credential store must be a root-owned real directory'
        fi
        mkdir -- "$builder_directory"
        builder_directory_created=1
        chown root:homekhelper-builder "$builder_directory"
        chmod 0750 "$builder_directory"
        if [[ ! -e /var/cache/homekhelper-builder ]]; then
            mkdir -- /var/cache/homekhelper-builder
            builder_cache_root_created=1
            chown root:root /var/cache/homekhelper-builder
            chmod 0755 /var/cache/homekhelper-builder
        else
            [[ -d /var/cache/homekhelper-builder ]] \
                || fail 'builder cache root must be a real directory'
        fi
        if [[ ! -e /var/cache/homekhelper-builder/bases ]]; then
            mkdir -- /var/cache/homekhelper-builder/bases
            builder_base_cache_created=1
            chown homekhelper-builder:homekhelper-builder /var/cache/homekhelper-builder/bases
            chmod 0700 /var/cache/homekhelper-builder/bases
        else
            [[ -d /var/cache/homekhelper-builder/bases ]] \
                || fail 'builder base cache must be a real directory'
        fi

        stage=$(mktemp -d "$builder_directory/.setup.XXXXXXXX")
        chmod 0700 "$stage"
        chown root:root "$stage"
        /usr/bin/corec builder-public-key --private-key "$generation_key" \
            --output "$stage/generation.pub"
        registry_paths=()
        for ((index=0; index<${#registry_keys[@]}; index++)); do
            require_public_file "${registry_keys[index]}"
            destination="$stage/registry-$((index + 1)).pub"
            install --owner homekhelper-builder --group homekhelper-builder --mode 0400 \
                "${registry_keys[index]}" "$destination"
            registry_paths+=("$destination")
        done
        /usr/bin/corec builder-keygen --private-key "$stage/response.key" \
            --public-key "$stage/response.pub"
        ensure_builder_host_credential_key
        systemd-creds encrypt --with-key=host --name=homekhelper-builder-generation.key \
            "$generation_key" "$stage/generation.cred" >/dev/null \
            || fail 'could not encrypt the root-owned generation signing key with the systemd host credential key'
        systemd-creds encrypt --with-key=host --name=homekhelper-builder-response.key \
            "$stage/response.key" "$stage/response.cred" >/dev/null \
            || fail 'could not encrypt the response signing key with the systemd host credential key'
        chmod 0600 "$stage/generation.cred" "$stage/response.cred"
        chown root:root "$stage/response.pub" "$stage/generation.pub"
        chmod 0644 "$stage/response.pub" "$stage/generation.pub"
        token=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
        [[ $token =~ ^[A-Za-z0-9_-]{43}$ ]] || fail 'secure token generation failed'
        install --owner homekhelper-builder --group homekhelper-builder --mode 0600 \
            /dev/null "$stage/auth.token"
        printf '%s\n' "$token" > "$stage/auth.token"
        unset token

        verified=$(/usr/bin/corec verify "$base_generation" --trusted-public-key "$stage/generation.pub") \
            || fail 'base generation signature or target validation failed'
        base_id=${verified##* }
        [[ $base_id =~ ^[0-9a-fA-F-]{36}$ ]] || fail 'corec returned an invalid base generation ID'
        bootstrap_public_key="$builder_directory/.bootstrap-generation.pub"
        install --owner homekhelper-builder --group homekhelper-builder --mode 0400 \
            "$stage/generation.pub" "$bootstrap_public_key"
        runuser --user homekhelper-builder -- /usr/bin/corec builder-import-base "$base_generation" \
            --base-cache /var/cache/homekhelper-builder/bases \
            --trusted-public-key "$bootstrap_public_key"
        rm -f -- "$bootstrap_public_key"
        imported_base_id=$base_id

        generation_credential_created=1
        install --owner root --group root --mode 0600 \
            "$stage/generation.cred" "$generation_credential"
        response_credential_created=1
        install --owner root --group root --mode 0600 \
            "$stage/response.cred" "$response_credential"
        install --owner homekhelper-builder --group homekhelper-builder --mode 0600 \
            "$stage/auth.token" "$builder_directory/auth.token"
        install --owner root --group root --mode 0644 "$stage/response.pub" "$builder_directory/response.pub"
        install --owner root --group root --mode 0644 "$stage/generation.pub" "$builder_directory/generation.pub"
        for source in "${registry_paths[@]}"; do
            install --owner homekhelper-builder --group homekhelper-builder --mode 0400 \
                "$source" "$builder_directory/$(basename -- "$source")"
        done
        registry_ca_path=''
        if [[ -n $registry_ca_certificate ]]; then
            registry_ca_path="$builder_directory/registry-ca.pem"
            install --owner root --group homekhelper-builder --mode 0640 \
                "$registry_ca_certificate" "$registry_ca_path"
        fi
        registry_value=''
        for ((index=0; index<${#registry_keys[@]}; index++)); do
            [[ -z $registry_value ]] || registry_value+=','
            registry_value+="$builder_directory/registry-$((index + 1)).pub"
        done
        registry_ca_environment=''
        if [[ -n $registry_ca_path ]]; then
            registry_ca_environment="HOMEKHELPER_BUILDER_REGISTRY_CA_CERTIFICATE=$registry_ca_path"
        fi
        atomic_write "$builder_directory/builder.env" 0600 root root <<EOF
HOMEKHELPER_BUILDER_REGISTRY_URL=$registry_url
HOMEKHELPER_BUILDER_REGISTRY_PUBLIC_KEYS=$registry_value
HOMEKHELPER_BUILDER_AUTH_TOKEN_FILE=$builder_directory/auth.token
$registry_ca_environment
HOMEKHELPER_BUILDER_BOOTSTRAP_BASE_GENERATION_ID=$base_id
EOF
        systemctl daemon-reload
        builder_service_activation_attempted=1
        systemctl enable --now homekhelper-builder.service
        systemctl is-active --quiet homekhelper-builder.service \
            || fail 'builder service did not become active; inspect journalctl -u homekhelper-builder.service'
        builder_setup_complete=1
        printf 'Builder service: active (loopback 127.0.0.1:9444)\n'
        printf 'Response public key for the client: %s/response.pub\n' "$builder_directory"
        printf 'Transfer the bearer token securely from %s/auth.token to each client host.\n' "$builder_directory"
        printf 'TLS is provided by the HTTPS reverse proxy; use the reviewed Nginx example in packaging/reverse-proxy/.\n'
        ;;
    client)
        need_root
        endpoint=''
        token_file=''
        response_public_key=''
        ca_certificate=''
        while (($#)); do
            case "$1" in
                --endpoint) (($# >= 2)) || usage; endpoint=$2; shift 2 ;;
                --token-file) (($# >= 2)) || usage; token_file=$2; shift 2 ;;
                --response-public-key) (($# >= 2)) || usage; response_public_key=$2; shift 2 ;;
                --ca-certificate) (($# >= 2)) || usage; ca_certificate=$2; shift 2 ;;
                *) usage ;;
            esac
        done
        validate_https_url "$endpoint"
        [[ $token_file == /* && -f $token_file && ! -L $token_file ]] \
            || fail 'token file must be an absolute regular file'
        validate_token_file "$token_file"
        require_public_file "$response_public_key"
        [[ -x /usr/bin/homekhelperd && -x /usr/bin/corec ]] \
            || fail 'install HomeKhelper before configuring a builder client'
        id --user homekhelper >/dev/null 2>&1 || fail 'the homekhelper service account is missing'
        [[ -d /etc/homekhelper && ! -L /etc/homekhelper ]] \
            || fail '/etc/homekhelper must be a real configuration directory'
        [[ ! -e /etc/homekhelper/builder-client.env && ! -L /etc/homekhelper/builder-client.env \
            && ! -e /etc/homekhelper/builder.token && ! -L /etc/homekhelper/builder.token \
            && ! -e /etc/homekhelper/builder-response.pub && ! -L /etc/homekhelper/builder-response.pub \
            && ! -e /etc/homekhelper/builder-ca.pem && ! -L /etc/homekhelper/builder-ca.pem ]] \
            || fail 'a builder client is already configured; remove nothing until its keys are preserved'
        setup_stage=$(mktemp -d /etc/homekhelper/.builder-client-setup.XXXXXXXX)
        client_setup_complete=0
        client_setup_public_key_created=0
        client_setup_token_created=0
        client_setup_ca_created=0
        client_setup_environment_created=0
        client_setup_restart_attempted=0
        client_setup_cleanup() {
            local status=$?
            local rollback_failed=0
            if [[ ${client_setup_complete:-0} != 1 ]]; then
                if [[ ${client_setup_environment_created:-0} == 1 ]]; then
                    rm -f -- /etc/homekhelper/builder-client.env || rollback_failed=1
                fi
                if [[ ${client_setup_token_created:-0} == 1 ]]; then
                    rm -f -- /etc/homekhelper/builder.token || rollback_failed=1
                fi
                if [[ ${client_setup_public_key_created:-0} == 1 ]]; then
                    rm -f -- /etc/homekhelper/builder-response.pub || rollback_failed=1
                fi
                if [[ ${client_setup_ca_created:-0} == 1 ]]; then
                    rm -f -- /etc/homekhelper/builder-ca.pem || rollback_failed=1
                fi
                if [[ ${client_setup_restart_attempted:-0} == 1 && $rollback_failed == 0 ]]; then
                    systemctl daemon-reload >/dev/null 2>&1 || true
                    if systemctl restart homekhelperd.service >/dev/null 2>&1 \
                        && systemctl is-active --quiet homekhelperd.service; then
                        printf '%s\n' 'Builder client setup failed; the daemon was restarted with builder access disabled.' >&2
                    else
                        printf '%s\n' 'Builder client setup rollback removed the new credentials, but the daemon needs manual recovery.' >&2
                    fi
                elif ((rollback_failed)); then
                    printf '%s\n' 'Builder client setup rollback could not remove every created file; inspect /etc/homekhelper before retrying.' >&2
                fi
            fi
            if [[ -n ${setup_stage:-} && -d $setup_stage ]]; then
                rm -rf -- "$setup_stage" \
                    || printf 'Builder client setup staging data remains at %s\n' "$setup_stage" >&2
            fi
            exit "$status"
        }
        trap client_setup_cleanup EXIT
        if [[ -n $ca_certificate ]]; then
            require_public_file "$ca_certificate"
            install --owner root --group root --mode 0644 "$ca_certificate" "$setup_stage/builder-ca.pem"
        fi
        install --owner root --group root --mode 0644 "$response_public_key" \
            "$setup_stage/builder-response.pub"
        install --owner homekhelper --group homekhelper --mode 0600 "$token_file" \
            "$setup_stage/builder.token"
        if [[ -n $ca_certificate ]]; then
            atomic_write "$setup_stage/builder-client.env" 0600 root root <<EOF
HOMEKHELPER_PLUGIN_BUILDER_URL=$endpoint
HOMEKHELPER_PLUGIN_BUILDER_PUBLIC_KEY=/etc/homekhelper/builder-response.pub
HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token
HOMEKHELPER_PLUGIN_BUILDER_CA_CERTIFICATE=/etc/homekhelper/builder-ca.pem
EOF
        else
            atomic_write "$setup_stage/builder-client.env" 0600 root root <<EOF
HOMEKHELPER_PLUGIN_BUILDER_URL=$endpoint
HOMEKHELPER_PLUGIN_BUILDER_PUBLIC_KEY=/etc/homekhelper/builder-response.pub
HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token
EOF
        fi
        if [[ -n $ca_certificate ]]; then
            mv -- "$setup_stage/builder-ca.pem" /etc/homekhelper/builder-ca.pem
            client_setup_ca_created=1
        fi
        mv -- "$setup_stage/builder-response.pub" /etc/homekhelper/builder-response.pub
        client_setup_public_key_created=1
        mv -- "$setup_stage/builder.token" /etc/homekhelper/builder.token
        client_setup_token_created=1
        mv -- "$setup_stage/builder-client.env" /etc/homekhelper/builder-client.env
        client_setup_environment_created=1
        systemctl daemon-reload
        client_setup_restart_attempted=1
        systemctl restart homekhelperd.service
        systemctl is-active --quiet homekhelperd.service \
            || fail 'daemon did not become active after builder configuration; inspect its journal'
        client_setup_complete=1
        printf 'Optional signed remote builder client: configured (%s)\n' "$endpoint"
        ;;
    client-remove)
        need_root
        client_directory=/etc/homekhelper
        client_environment="$client_directory/builder-client.env"
        client_token="$client_directory/builder.token"
        client_public_key="$client_directory/builder-response.pub"
        client_ca="$client_directory/builder-ca.pem"
        [[ -d $client_directory && ! -L $client_directory ]] \
            || fail '/etc/homekhelper must be a real configuration directory'
        [[ -f $client_environment && ! -L $client_environment ]] \
            || fail 'managed builder client configuration is missing or is not a regular file'
        [[ $(stat --format='%U:%G:%a' -- "$client_environment") == root:root:600 ]] \
            || fail 'builder client configuration ownership or mode differs from the managed setup'
        mapfile -t client_environment_lines < "$client_environment"
        [[ ${#client_environment_lines[@]} == 3 || ${#client_environment_lines[@]} == 4 ]] \
            || fail 'builder client configuration has an unexpected format; preserve it and inspect manually'
        [[ ${client_environment_lines[0]} == HOMEKHELPER_PLUGIN_BUILDER_URL=* \
            && ${client_environment_lines[1]} == HOMEKHELPER_PLUGIN_BUILDER_PUBLIC_KEY=/etc/homekhelper/builder-response.pub \
            && ${client_environment_lines[2]} == HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token ]] \
            || fail 'builder client configuration is not in the managed format; preserve it and inspect manually'
        endpoint=${client_environment_lines[0]#*=}
        validate_https_url "$endpoint"
        has_client_ca=0
        if ((${#client_environment_lines[@]} == 4)); then
            [[ ${client_environment_lines[3]} == HOMEKHELPER_PLUGIN_BUILDER_CA_CERTIFICATE=/etc/homekhelper/builder-ca.pem ]] \
                || fail 'builder client CA configuration is not in the managed format'
            has_client_ca=1
        fi
        [[ -f $client_token && ! -L $client_token \
            && $(stat --format='%U:%G:%a' -- "$client_token") == homekhelper:homekhelper:600 ]] \
            || fail 'managed builder token is missing or has unexpected ownership or mode'
        [[ -f $client_public_key && ! -L $client_public_key \
            && $(stat --format='%U:%G:%a' -- "$client_public_key") == root:root:644 ]] \
            || fail 'managed builder public key is missing or has unexpected ownership or mode'
        if ((has_client_ca)); then
            [[ -f $client_ca && ! -L $client_ca \
                && $(stat --format='%U:%G:%a' -- "$client_ca") == root:root:644 ]] \
                || fail 'managed builder CA is missing or has unexpected ownership or mode'
        elif [[ -e $client_ca || -L $client_ca ]]; then
            fail 'an unmanaged builder CA file exists; preserve it and inspect manually'
        fi
        command -v systemctl >/dev/null || fail 'systemd is required'
        [[ -x /usr/bin/homekhelperd ]] || fail 'HomeKhelper is not installed'
        backup_directory=$(mktemp -d "$client_directory/.builder-client-remove.XXXXXXXX")
        chmod 0700 "$backup_directory"
        client_remove_complete=0
        client_remove_cleanup() {
            local status=$?
            local restore_failed=0
            if [[ ${client_remove_complete:-0} != 1 && -n ${backup_directory:-} \
                && -d $backup_directory && ! -L $backup_directory ]]; then
                for name in builder-client.env builder.token builder-response.pub builder-ca.pem; do
                    if [[ -e $backup_directory/$name || -L $backup_directory/$name ]]; then
                        if [[ -e $client_directory/$name || -L $client_directory/$name ]]; then
                            restore_failed=1
                        elif ! mv -- "$backup_directory/$name" "$client_directory/$name"; then
                            restore_failed=1
                        fi
                    fi
                done
                if ((restore_failed == 0)); then
                    systemctl daemon-reload || restore_failed=1
                    systemctl restart homekhelperd.service || restore_failed=1
                    systemctl is-active --quiet homekhelperd.service || restore_failed=1
                fi
                if ((restore_failed == 0)); then
                    rmdir -- "$backup_directory" 2>/dev/null || true
                    printf '%s\n' 'Builder client removal failed; the original configuration was restored.' >&2
                else
                    printf 'Builder client removal rollback needs recovery; preserved files in %s\n' \
                        "$backup_directory" >&2
                fi
            fi
            exit "$status"
        }
        trap client_remove_cleanup EXIT
        for name in builder-client.env builder.token builder-response.pub; do
            mv -- "$client_directory/$name" "$backup_directory/$name"
        done
        if ((has_client_ca)); then
            mv -- "$client_ca" "$backup_directory/builder-ca.pem"
        fi
        systemctl daemon-reload
        systemctl restart homekhelperd.service \
            || fail 'daemon restart failed; restoring the previous builder client configuration'
        systemctl is-active --quiet homekhelperd.service \
            || fail 'daemon is not active after removing builder client; restoring its previous configuration'
        client_remove_complete=1
        if rm -rf -- "$backup_directory"; then
            printf '%s\n' 'Optional signed remote builder client: removed; daemon restarted without builder access.'
        else
            printf 'Builder access is disabled, but root-only credential backup remains at %s\n' \
                "$backup_directory" >&2
        fi
        ;;
    *) usage ;;
esac
