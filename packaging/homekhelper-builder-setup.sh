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
  sudo packaging/homekhelper-builder-setup.sh client \
    --endpoint HTTPS_URL --token-file PRIVATE_TOKEN --response-public-key PUBLIC_KEY \
    [--ca-certificate PEM]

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
    [[ -f $1 && ! -L $1 ]] || fail 'token input must be a regular non-symlink file'
    token=$(<"$1")
    token=${token%$'\n'}
    [[ $token =~ ^[A-Za-z0-9_-]{43}$ ]] || fail 'token must be a 43-character base64url credential'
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
        [[ ! -L /var/cache/homekhelper-builder \
            && ! -L /var/cache/homekhelper-builder/bases ]] \
            || fail 'builder cache paths must not be symbolic links'

        builder_setup_complete=0
        builder_directory_created=0
        builder_cache_root_created=0
        builder_base_cache_created=0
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
                        rm -rf -- "/var/cache/homekhelper-builder/bases/$imported_base_id" \
                            || printf 'HomeKhelper builder setup: could not remove imported base %s\n' "$imported_base_id" >&2
                    fi
                    if [[ ${builder_directory_created:-0} == 1 ]]; then
                        rm -rf -- "$builder_directory" \
                            || printf 'HomeKhelper builder setup: could not remove configuration directory %s\n' "$builder_directory" >&2
                    fi
                    if [[ ${builder_service_activation_attempted:-0} == 1 \
                        && ${builder_state_directory_initially_absent:-0} == 1 ]]; then
                        rm -rf -- "$builder_state_directory" \
                            || printf 'HomeKhelper builder setup: could not remove state directory %s\n' "$builder_state_directory" >&2
                    fi
                    if [[ ${builder_base_cache_created:-0} == 1 ]]; then
                        rmdir /var/cache/homekhelper-builder/bases 2>/dev/null || true
                    fi
                    if [[ ${builder_cache_root_created:-0} == 1 ]]; then
                        rmdir /var/cache/homekhelper-builder 2>/dev/null || true
                    fi
                fi
            fi
            exit "$status"
        }
        trap builder_setup_cleanup EXIT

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
        chown homekhelper-builder:homekhelper-builder "$stage"
        install --owner homekhelper-builder --group homekhelper-builder --mode 0600 \
            "$generation_key" "$stage/generation.key"
        /usr/bin/corec builder-public-key --private-key "$stage/generation.key" \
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
        chown homekhelper-builder:homekhelper-builder "$stage/response.key"
        chmod 0600 "$stage/response.key"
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
        runuser --user homekhelper-builder -- /usr/bin/corec builder-import-base "$base_generation" \
            --base-cache /var/cache/homekhelper-builder/bases \
            --trusted-public-key "$stage/generation.pub"
        imported_base_id=$base_id

        install --owner homekhelper-builder --group homekhelper-builder --mode 0600 \
            "$stage/generation.key" "$builder_directory/generation.key"
        install --owner homekhelper-builder --group homekhelper-builder --mode 0600 \
            "$stage/response.key" "$builder_directory/response.key"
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
HOMEKHELPER_BUILDER_GENERATION_SIGNING_KEY=$builder_directory/generation.key
HOMEKHELPER_BUILDER_RESPONSE_SIGNING_KEY=$builder_directory/response.key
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
        if [[ -n $ca_certificate ]]; then
            require_public_file "$ca_certificate"
            install --owner root --group root --mode 0644 "$ca_certificate" /etc/homekhelper/builder-ca.pem
        fi
        install --owner root --group root --mode 0644 "$response_public_key" \
            /etc/homekhelper/builder-response.pub
        install --owner homekhelper --group homekhelper --mode 0600 "$token_file" \
            /etc/homekhelper/builder.token
        if [[ -n $ca_certificate ]]; then
            atomic_write /etc/homekhelper/builder-client.env 0600 root root <<EOF
HOMEKHELPER_PLUGIN_BUILDER_URL=$endpoint
HOMEKHELPER_PLUGIN_BUILDER_PUBLIC_KEY=/etc/homekhelper/builder-response.pub
HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token
HOMEKHELPER_PLUGIN_BUILDER_CA_CERTIFICATE=/etc/homekhelper/builder-ca.pem
EOF
        else
            atomic_write /etc/homekhelper/builder-client.env 0600 root root <<EOF
HOMEKHELPER_PLUGIN_BUILDER_URL=$endpoint
HOMEKHELPER_PLUGIN_BUILDER_PUBLIC_KEY=/etc/homekhelper/builder-response.pub
HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token
EOF
        fi
        systemctl daemon-reload
        systemctl restart homekhelperd.service
        systemctl is-active --quiet homekhelperd.service \
            || fail 'daemon did not become active after builder configuration; inspect its journal'
        printf 'Optional signed remote builder client: configured (%s)\n' "$endpoint"
        ;;
    *) usage ;;
esac
