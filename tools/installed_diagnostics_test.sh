#!/usr/bin/env bash
# Exercise the read-only service and health checks with local command stubs (no host services/network).
set -Eeuo pipefail

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly temporary_directory=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-diagnostics.XXXXXXXX")
readonly stubs="$temporary_directory/bin"
readonly diagnostics_root="$temporary_directory/install-root"
trap 'rm -rf -- "$temporary_directory"' EXIT
mkdir -p -- "$stubs" "$diagnostics_root/usr/bin" "$diagnostics_root/usr/lib/homekhelper" \
    "$diagnostics_root/etc/systemd/system"
readonly runtime_root="$temporary_directory/runtime"
mkdir -p -- "$runtime_root"
export HOMEKHELPER_DIAGNOSTICS_RUNTIME_ROOT="$runtime_root"

inventory="$diagnostics_root/usr/lib/homekhelper/installed-artifacts.sha256"
: > "$inventory"
for relative in \
    usr/bin/homekhelperd usr/bin/homekhelper-privileged usr/bin/homekhelper-webdav \
    usr/bin/homekhelper-generation-resolver usr/bin/homekhelper-buildd \
    usr/bin/homekhelper-diagnostics \
    usr/bin/homectl usr/bin/corec \
    usr/lib/homekhelper/recover-debian-install.sh \
    usr/lib/homekhelper/installer-health.sh \
    etc/systemd/system/homekhelperd.service \
    etc/systemd/system/mnt-homekhelper-storage.mount \
    etc/systemd/system/homekhelper-privileged.service \
    etc/systemd/system/homekhelper-webdav.service \
    etc/systemd/system/homekhelper-buildd@.service \
    etc/systemd/system/homekhelper-builder.service \
    etc/systemd/system/homekhelper-installer-recovery.service \
    etc/systemd/system/homekhelper-openvpn@.service \
    etc/systemd/system/homekhelper-openvpn-client@.service \
    etc/systemd/system/homekhelper-luks-boot@.service; do
    if [[ $relative == usr/bin/corec ]]; then
        cat > "$diagnostics_root/$relative" <<'COREC_STUB'
#!/usr/bin/env bash
[[ $1 == verify && $3 == --trusted-public-key ]] || exit 2
[[ ${TEST_COREC_VERIFY_FAILURE:-false} == false ]] || exit 1
generation_id=${TEST_COREC_VERIFY_ID:-${2##*/}}
printf 'verified %s\n' "$generation_id"
COREC_STUB
    else
        printf 'diagnostic fixture: %s\n' "$relative" > "$diagnostics_root/$relative"
    fi
    if [[ $relative == usr/bin/* || $relative == usr/lib/homekhelper/recover-debian-install.sh ]]; then
        chmod 0755 "$diagnostics_root/$relative"
    else
        chmod 0644 "$diagnostics_root/$relative"
    fi
    digest=$(sha256sum -- "$diagnostics_root/$relative" | cut -d' ' -f1)
    printf '%s  %s\n' "$digest" "$relative" >> "$inventory"
done
chmod 0644 "$inventory"
ln -s "$diagnostics_root/usr/bin/homekhelperd" "$runtime_root/current-daemon"

cat > "$stubs/uname" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "${TEST_PLATFORM:-Linux}"
STUB
cat > "$stubs/systemctl" <<'STUB'
#!/usr/bin/env bash
unit=${!#}
if [[ $1 == is-active && $unit == homekhelper-builder.service ]]; then
    [[ ${TEST_BUILDER_STATE:-disabled} == active ]]
    exit
fi
if [[ $1 == is-enabled && $unit == homekhelper-builder.service ]]; then
    [[ ${TEST_BUILDER_STATE:-disabled} == enabled ]]
    exit
fi
[[ ${TEST_SERVICE_STATE:-active} == active ]]
STUB
cat > "$stubs/launchctl" <<'STUB'
#!/usr/bin/env bash
[[ ${TEST_SERVICE_STATE:-active} == active ]]
STUB
cat > "$stubs/id" <<'STUB'
#!/usr/bin/env bash
[[ $# == 2 && $2 == homekhelper ]] || exit 1
case "$1" in
    -u|-g) printf '%s\n' 991 ;;
    *) exit 1 ;;
esac
STUB
cat > "$stubs/curl" <<'STUB'
#!/usr/bin/env bash
url=${!#}
if [[ $url == */healthz ]]; then
    if [[ -n ${TEST_CURL_LOG:-} ]]; then printf '%s\n' "$url" >> "$TEST_CURL_LOG"; fi
    if [[ ${TEST_BUILDER_HEALTH+x} ]]; then
        printf '%s\n' "$TEST_BUILDER_HEALTH"
    else
        printf '%s\n' '{"status":"ready"}'
    fi
    printf '%s\n' "${TEST_BUILDER_HTTP_STATUS:-200}"
    exit
fi
printf '%s\n' "${TEST_HEALTH:-{\"status\":\"ok\",\"platform\":{\"os\":\"linux\",\"architecture\":\"x86_64\",\"support_level\":\"experimental\"}}}"
STUB
chmod 0755 "$stubs"/*
cat > "$stubs/stat" <<'STUB'
#!/usr/bin/env bash
if [[ "$1" == --format && "$2" == %u:%g:%a ]]; then
    mode=$(/usr/bin/stat --format '%a' "$3")
    case "$3" in
        */builder-client.env)
            printf '%s\n' "${TEST_BUILDER_CONFIG_METADATA:-0:0:600}"
            exit 0
            ;;
        */builder.token)
            printf '%s\n' "${TEST_BUILDER_TOKEN_METADATA:-991:991:600}"
            exit 0
            ;;
        */builder-response.pub)
            printf '%s\n' "${TEST_BUILDER_KEY_METADATA:-0:0:644}"
            exit 0
            ;;
        */builder-ca.pem)
            printf '%s\n' "${TEST_BUILDER_CA_METADATA:-0:0:644}"
            exit 0
            ;;
    esac
    owner_group=0:0
    if [[ -n $TEST_INSTALLED_OWNER_GROUP ]]; then owner_group=$TEST_INSTALLED_OWNER_GROUP; fi
    printf '%s:%s\n' "$owner_group" "$mode"
elif [[ "$1" == --format && "$2" == %u:%a && $3 == */builder.env ]]; then
    printf '%s\n' "${TEST_BUILDER_ENV_METADATA:-0:600}"
elif [[ "$1" == --format && "$2" == %u:%a && $3 == */var/lib/homekhelper-generations/* ]]; then
    if [[ $3 == "${TEST_GENERATION_UNSAFE_PATH:-}" ]]; then
        printf '%s\n' "${TEST_GENERATION_UNSAFE_METADATA:-1000:755}"
    else
        mode=$(/usr/bin/stat --format '%a' "$3")
        printf '0:%s\n' "$mode"
    fi
else
    exec /usr/bin/stat "$@"
fi
STUB
chmod 0755 "$stubs/stat"

HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" \
    > "$temporary_directory/linux.out"
grep -Fxq 'health: ok' "$temporary_directory/linux.out"
grep -Fxq 'installed artifacts: verified (20 files)' "$temporary_directory/linux.out"
grep -Fxq 'generation: package daemon (no activated generation)' "$temporary_directory/linux.out"
grep -Fxq 'generation runtime link: verified' "$temporary_directory/linux.out"
grep -Fxq 'optional remote builder service: disabled' "$temporary_directory/linux.out"
grep -Fxq 'optional remote builder client: disabled' "$temporary_directory/linux.out"

# The build worker requires the installer recovery unit before running a generation activation.
# Diagnostics must therefore reject an inventory that omits its recovery prerequisite.
inventory_backup="$temporary_directory/installed-artifacts.sha256"
cp -- "$inventory" "$inventory_backup"
grep -v '  etc/systemd/system/homekhelper-installer-recovery.service$' \
    "$inventory_backup" > "$inventory"
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" \
    > "$temporary_directory/missing-recovery-unit.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted an inventory that omitted the installer recovery unit' >&2
    exit 1
fi
grep -Fq 'installed artifact inventory omits etc/systemd/system/homekhelper-installer-recovery.service' \
    "$temporary_directory/missing-recovery-unit.out"
mv -- "$inventory_backup" "$inventory"

# A selected generation must be signature-verified and match the systemd runtime link.
generation_id=12345678-1234-1234-1234-123456789abc
generation_root="$diagnostics_root/var/lib/homekhelper-generations"
generation_directory="$generation_root/$generation_id"
install -d "$generation_directory/bin"
printf '%s\n' "$generation_id" > "$generation_root/current"
printf '%s\n' 'test-only public key' > "$generation_root/trusted-generation-public-key"
printf '%s\n' 'generation daemon fixture' > "$generation_directory/bin/homekhelperd"
chmod 0644 "$generation_root/current" "$generation_root/trusted-generation-public-key"
ln -s "$generation_directory/bin/homekhelperd" "$temporary_directory/generation-daemon-link"
mv -Tf "$temporary_directory/generation-daemon-link" "$runtime_root/current-daemon"
TEST_COREC_VERIFY_FAILURE=false HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/generation.out"
grep -Fxq "generation: $generation_id (signature, payloads and selection verified)" \
    "$temporary_directory/generation.out"

# A durable activation journal means a daemon restart may still need to restore the previous
# pointers and managed-state snapshot. Diagnostics must call out that recovery boundary directly
# instead of reporting only a generic service or health failure.
activation_journal="$generation_root/activation-recovery.json"
printf '%s\n' '{"format_version":1}' > "$activation_journal"
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" \
    > "$temporary_directory/activation-pending.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted a pending generation activation journal' >&2
    exit 1
fi
grep -Fq 'a generation activation journal is pending; systemd recovery runs before daemon startup' \
    "$temporary_directory/activation-pending.out"
rm -f -- "$activation_journal"

if TEST_GENERATION_UNSAFE_PATH="$generation_directory" \
    TEST_GENERATION_UNSAFE_METADATA=1000:755 \
    HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" \
    > "$temporary_directory/generation-unowned.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted a selected generation directory not owned by root' >&2
    exit 1
fi
grep -Fq 'selected generation tree contains an entry not owned by root' \
    "$temporary_directory/generation-unowned.out"
if TEST_GENERATION_UNSAFE_PATH="$generation_directory/bin" \
    TEST_GENERATION_UNSAFE_METADATA=0:775 \
    HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" \
    > "$temporary_directory/generation-writable.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted a group-writable generation directory' >&2
    exit 1
fi
grep -Fq 'selected generation tree contains a group- or world-writable entry' \
    "$temporary_directory/generation-writable.out"
ln -s /etc/passwd "$generation_directory/unsafe-link"
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" \
    > "$temporary_directory/generation-symlink.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted a symlink inside the selected generation' >&2
    exit 1
fi
grep -Fq 'selected generation tree contains a symbolic link or unsupported file type' \
    "$temporary_directory/generation-symlink.out"
rm -f -- "$generation_directory/unsafe-link"
ln -s "$diagnostics_root/usr/bin/homekhelperd" "$temporary_directory/package-daemon-link"
mv -Tf "$temporary_directory/package-daemon-link" "$runtime_root/current-daemon"
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/generation-mismatch.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted a runtime link for a different selected generation' >&2
    exit 1
fi
grep -Fq 'resolved daemon runtime link does not match the selected installation' \
    "$temporary_directory/generation-mismatch.out"
ln -s "$generation_directory/bin/homekhelperd" "$temporary_directory/generation-daemon-link"
mv -Tf "$temporary_directory/generation-daemon-link" "$runtime_root/current-daemon"
if TEST_COREC_VERIFY_FAILURE=true HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/generation-invalid-signature.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted a generation rejected by corec verification' >&2
    exit 1
fi
grep -Fq 'selected generation failed signature, payload or platform verification' \
    "$temporary_directory/generation-invalid-signature.out"
rm -rf -- "$generation_root"
ln -s "$diagnostics_root/usr/bin/homekhelperd" "$temporary_directory/package-daemon-link"
mv -Tf "$temporary_directory/package-daemon-link" "$runtime_root/current-daemon"
luks_unit="$diagnostics_root/etc/systemd/system/homekhelper-luks-boot@.service"
mv -- "$luks_unit" "$temporary_directory/homekhelper-luks-boot@.service"
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > /dev/null 2>&1; then
    printf '%s\n' 'diagnostics accepted an installation missing its managed LUKS boot unit' >&2
    exit 1
fi
mv -- "$temporary_directory/homekhelper-luks-boot@.service" "$luks_unit"
TEST_BUILDER_STATE=active HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/builder-active.out"
grep -Fxq 'optional remote builder service: active' "$temporary_directory/builder-active.out"
grep -Fxq 'optional remote builder health: ready' "$temporary_directory/builder-active.out"
TEST_BUILDER_STATE=active TEST_BUILDER_HEALTH='{"status":"near_limit"}' \
    HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/builder-near-limit.out"
grep -Fxq 'optional remote builder health: near cache limit' \
    "$temporary_directory/builder-near-limit.out"
if TEST_BUILDER_STATE=active TEST_BUILDER_HEALTH='{"status":"full"}' \
    TEST_BUILDER_HTTP_STATUS=503 \
    HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/builder-full.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted a full remote builder cache' >&2
    exit 1
fi
grep -Fq 'optional remote builder cache is full' "$temporary_directory/builder-full.out"
if TEST_BUILDER_STATE=active TEST_BUILDER_HEALTH='not json' \
    HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/builder-invalid-json.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted an invalid remote builder health response' >&2
    exit 1
fi
if TEST_BUILDER_STATE=active TEST_BUILDER_HTTP_STATUS=503 \
    HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/builder-http-error.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted an HTTP failure with a ready response body' >&2
    exit 1
fi
grep -Fq 'optional remote builder health returned HTTP 503' \
    "$temporary_directory/builder-http-error.out"
install -d "$diagnostics_root/etc/homekhelper-builder"
printf '%s\n' 'HOMEKHELPER_BUILDER_BIND=[::1]:19444' \
    > "$diagnostics_root/etc/homekhelper-builder/builder.env"
chmod 0600 "$diagnostics_root/etc/homekhelper-builder/builder.env"
TEST_BUILDER_STATE=active TEST_CURL_LOG="$temporary_directory/builder-curl.log" \
    HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/builder-custom-bind.out"
grep -Fxq 'http://[::1]:19444/healthz' "$temporary_directory/builder-curl.log"
printf '%s\n' 'HOMEKHELPER_BUILDER_BIND=0.0.0.0:19444' \
    > "$diagnostics_root/etc/homekhelper-builder/builder.env"
if TEST_BUILDER_STATE=active HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/builder-public-bind.out" 2>&1; then
    printf '%s\n' 'diagnostics probed a non-loopback builder endpoint' >&2
    exit 1
fi
grep -Fq 'optional remote builder bind configuration is invalid' \
    "$temporary_directory/builder-public-bind.out"
rm -rf -- "$diagnostics_root/etc/homekhelper-builder"
if TEST_BUILDER_STATE=enabled HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/builder-enabled-inactive.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted an enabled but inactive optional builder service' >&2
    exit 1
fi
grep -Fq 'optional remote builder service is enabled but inactive' \
    "$temporary_directory/builder-enabled-inactive.out"
install -d "$diagnostics_root/etc/homekhelper"
builder_directory="$diagnostics_root/etc/homekhelper"
cat > "$builder_directory/builder-client.env" <<'EOF'
HOMEKHELPER_PLUGIN_BUILDER_URL=https://builder.example
HOMEKHELPER_PLUGIN_BUILDER_PUBLIC_KEY=/etc/homekhelper/builder-response.pub
HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token
EOF
printf '%s\n' 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq' > "$builder_directory/builder.token"
printf '%s\n' 'test-only builder response key' > "$builder_directory/builder-response.pub"
chmod 0600 "$builder_directory/builder-client.env" "$builder_directory/builder.token"
chmod 0644 "$builder_directory/builder-response.pub"
HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" \
    > "$temporary_directory/builder-client.out" 2>&1
grep -Fxq 'optional remote builder client: configured (credential metadata verified)' \
    "$temporary_directory/builder-client.out"
for sensitive_value in \
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq' \
    'https://builder.example' \
    '/etc/homekhelper/builder-response.pub' \
    '/etc/homekhelper/builder.token'; do
    if grep --fixed-strings --quiet -- "$sensitive_value" \
        "$temporary_directory/builder-client.out"; then
        printf 'diagnostics exposed sensitive builder configuration: %s\n' \
            "$sensitive_value" >&2
        exit 1
    fi
done
printf '%s\n' 'invalid-builder-token' > "$builder_directory/builder.token"
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/builder-invalid-token.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted a builder token with an invalid format' >&2
    exit 1
fi
grep -Fq 'remote builder token has an invalid format' \
    "$temporary_directory/builder-invalid-token.out"
printf '%s\n' 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq' > "$builder_directory/builder.token"
mv -- "$builder_directory/builder.token" "$temporary_directory/builder.token"
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/builder-missing-token.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted builder configuration with a missing token' >&2
    exit 1
fi
grep -Fq 'remote builder token is missing or unsafe' \
    "$temporary_directory/builder-missing-token.out"
mv -- "$temporary_directory/builder.token" "$builder_directory/builder.token"
if TEST_BUILDER_TOKEN_METADATA=991:991:644 \
    HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/builder-insecure-token.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted a world-readable builder token' >&2
    exit 1
fi
grep -Fq 'remote builder token must be owned by homekhelper mode 0600' \
    "$temporary_directory/builder-insecure-token.out"
rm -rf -- "$diagnostics_root/etc/homekhelper"
TEST_PLATFORM=Darwin PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/macos.out"
grep -Fxq 'service org.homekhelper.daemon: loaded' "$temporary_directory/macos.out"

if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" TEST_SERVICE_STATE=inactive PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > /dev/null 2>&1; then
    printf '%s\n' 'diagnostics accepted an inactive Linux service' >&2
    exit 1
fi
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" TEST_HEALTH='{"status":"unavailable"}' PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > /dev/null 2>&1; then
    printf '%s\n' 'diagnostics accepted an unhealthy API response' >&2
    exit 1
fi
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" TEST_HEALTH='not json' PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > /dev/null 2>&1; then
    printf '%s\n' 'diagnostics accepted an invalid health response' >&2
    exit 1
fi
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" TEST_HEALTH='{"status":"ok"}' PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > /dev/null 2>&1; then
    printf '%s\n' 'diagnostics accepted a health response without platform details' >&2
    exit 1
fi
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" TEST_PLATFORM=Plan9 PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > /dev/null 2>&1; then
    printf '%s\n' 'diagnostics accepted an unsupported operating system' >&2
    exit 1
fi
printf '%s\n' 'tampered installed daemon' >> "$diagnostics_root/usr/bin/homekhelperd"
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > /dev/null 2>&1; then
    printf '%s\n' 'diagnostics accepted an installed binary with a changed digest' >&2
    exit 1
fi
printf 'diagnostic fixture: usr/bin/homekhelperd\n' > "$diagnostics_root/usr/bin/homekhelperd"

diagnostics_command="$diagnostics_root/usr/bin/homekhelper-diagnostics"
cp -- "$diagnostics_command" "$temporary_directory/homekhelper-diagnostics.backup"
printf '%s\n' 'tampered diagnostic command' >> "$diagnostics_command"
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > /dev/null 2>&1; then
    printf '%s\n' 'diagnostics accepted its own installed command with a changed digest' >&2
    exit 1
fi
mv -- "$temporary_directory/homekhelper-diagnostics.backup" "$diagnostics_command"

for helper in recover-debian-install.sh installer-health.sh; do
    helper_path="$diagnostics_root/usr/lib/homekhelper/$helper"
    cp -- "$helper_path" "$temporary_directory/$helper.backup"
    printf '%s\n' 'tampered privileged recovery helper' >> "$helper_path"
    if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
        "$root_directory/tools/installed_diagnostics.sh" > /dev/null 2>&1; then
        printf 'diagnostics accepted a changed privileged installation helper: %s\n' "$helper" >&2
        exit 1
    fi
    mv -- "$temporary_directory/$helper.backup" "$helper_path"
done

if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" TEST_INSTALLED_OWNER_GROUP=1000:1000 \
    PATH="$stubs:$PATH" "$root_directory/tools/installed_diagnostics.sh" > /dev/null 2>&1; then
    printf '%s\n' 'diagnostics accepted an inventory owned by an unprivileged identity' >&2
    exit 1
fi

mkdir -p -- "$diagnostics_root/var/tmp/homekhelper-installer-rollback.pending"
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > /dev/null 2>&1; then
    printf '%s\n' 'diagnostics did not report an interrupted installer transaction' >&2
    exit 1
fi
rm -rf -- "$diagnostics_root/var/tmp/homekhelper-installer-rollback.pending"

# A power loss during the privileged container-root migration can leave its independent journal
# marker without an installer rollback snapshot. Diagnostics must still direct the operator to
# the recovery helper instead of presenting the host as healthy.
migration_marker="$diagnostics_root/var/lib/homekhelper-privileged/container-root-migration-v1.pending"
install -d -- "$diagnostics_root/var/lib/homekhelper-privileged"
printf '%s\n' 'homekhelper-container-root-migration-v1' > "$migration_marker"
if HOMEKHELPER_DIAGNOSTICS_ROOT="$diagnostics_root" PATH="$stubs:$PATH" \
    "$root_directory/tools/installed_diagnostics.sh" > "$temporary_directory/migration-pending.out" 2>&1; then
    printf '%s\n' 'diagnostics accepted an interrupted container-root migration' >&2
    exit 1
fi
grep -Fq 'interrupted container-root migration exists; run sudo /usr/lib/homekhelper/recover-debian-install.sh --recover' \
    "$temporary_directory/migration-pending.out"
printf '%s\n' 'Linux/macOS service checks, malformed health rejection and platform validation passed using local stubs.'
