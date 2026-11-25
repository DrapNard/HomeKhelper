#!/usr/bin/env bash
# Exercise the optional builder server bootstrap and activation rollback only inside an explicitly
# selected disposable Debian QCOW2 guest. No host service, path, disk, or network is modified.
set -euo pipefail
umask 077

: "${HOMEKHELPER_RUN_BUILDER_SETUP_VM_E2E:?set to 1 to run the disposable builder setup test}"
[[ $HOMEKHELPER_RUN_BUILDER_SETUP_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_BUILDER_SETUP_VM_E2E must be 1' >&2
    exit 2
}
: "${HOMEKHELPER_VM_ROOT:?set the root of the disposable Debian QCOW2 guest}"
: "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set the exact signed candidate installed in the guest}"

readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly vm_root=$(cd -- "$HOMEKHELPER_VM_ROOT" && pwd -P)
readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-$vm_root/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@$ssh_host}"
readonly known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-$vm_root/known_hosts}"
readonly local_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-builder-setup.XXXXXXXX")
readonly remote_root="/var/tmp/homekhelper-builder-setup-e2e-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"

fail() { printf 'builder setup VM E2E: %s\n' "$1" >&2; exit 1; }
cpu2() { nice -n 19 taskset -c 2 "$@"; }
ssh_vm() {
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
}
cleanup_local() {
    rm -rf -- "$local_root"
    ssh_vm "rm -rf -- '$remote_root'" >/dev/null 2>&1 || true
}
trap cleanup_local EXIT

[[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] \
    || fail 'SSH is permitted only through the loopback VM forward'
[[ -r $ssh_key && -r $known_hosts ]] || fail 'the selected disposable VM credentials are missing'
compgen -G "$vm_root/*.qcow2" >/dev/null || fail 'VM root must contain its Debian QCOW2 guest'
[[ -d $candidate_directory && ! -L $candidate_directory ]] \
    || fail 'signed candidate directory must be a real directory'
cpu2 "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
candidate_commit=$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")
[[ -n $candidate_commit && $candidate_commit == "$(git -C "$project_root" rev-parse HEAD)" ]] \
    || fail 'candidate commit differs from this checkout'
expected_corec=$(awk '$2 == "target/debug/corec" {print $1}' "$candidate_directory/artifacts.sha256")
expected_daemon=$(awk '$2 == "target/debug/homekhelperd" {print $1}' "$candidate_directory/artifacts.sha256")
[[ $expected_corec =~ ^[0-9a-f]{64}$ && $expected_daemon =~ ^[0-9a-f]{64}$ ]] \
    || fail 'candidate artifact inventory omits corec or homekhelperd'
ssh_vm 'virt=$(systemd-detect-virt --vm); case "$virt" in qemu|kvm) ;; *) exit 1 ;; esac; . /etc/os-release; test "$ID" = debian && test "$VERSION_ID" = 13; test -f /usr/lib/homekhelper/installed-artifacts.sha256'
for binary in corec homekhelperd; do
    if [[ $binary == corec ]]; then expected=$expected_corec; else expected=$expected_daemon; fi
    ssh_vm "awk '\$2 == \"usr/bin/$binary\" {print \$1}' /usr/lib/homekhelper/installed-artifacts.sha256 | grep --fixed-strings --line-regexp --quiet '$expected'"
done

mkdir -- "$local_root/candidate"
tar --extract --file "$candidate_directory/candidate-artifact.tar" \
    --directory "$local_root/candidate" --no-same-owner --no-same-permissions \
    packaging/homekhelper-builder-setup.sh
cmp --silent -- "$project_root/packaging/homekhelper-builder-setup.sh" \
    "$local_root/candidate/packaging/homekhelper-builder-setup.sh" \
    || fail 'signed builder setup script differs from the current source checkout'
git -C "$project_root" archive --format=tar "$candidate_commit" web \
    > "$local_root/candidate/web.tar"
[[ -s $local_root/candidate/web.tar ]] || fail 'candidate source archive has no web assets'
web_archive_sha256=$(sha256sum "$local_root/candidate/web.tar" | awk '{print $1}')
[[ $web_archive_sha256 =~ ^[0-9a-f]{64}$ ]] || fail 'could not fingerprint candidate web assets'
ssh_vm "test ! -e '$remote_root' && test ! -L '$remote_root' && install --directory --owner root --group root --mode 0700 '$remote_root'"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$local_root/candidate/packaging/homekhelper-builder-setup.sh" \
    "$ssh_target:$remote_root/homekhelper-builder-setup.sh"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$local_root/candidate/web.tar" "$ssh_target:$remote_root/web.tar"

remote_script="$local_root/guest-test.sh"
cat > "$remote_script" <<'REMOTE'
set -euo pipefail
umask 077
readonly root=$1
readonly generation_parent="${root}-generation"
readonly candidate_commit=$2
readonly expected_web_archive_sha256=$3
readonly setup="$root/homekhelper-builder-setup.sh"
readonly web_archive="$root/web.tar"
readonly base_generation="$generation_parent/base-generation"
readonly generation_key="$root/generation.key"
readonly registry_private="$root/registry.key"
readonly registry_public="$root/registry.pub"
readonly daemon_health=http://127.0.0.1:9080/api/v1/health
readonly builder_health=http://127.0.0.1:9444/healthz
readonly builder_configuration=/etc/homekhelper-builder
readonly builder_cache=/var/cache/homekhelper-builder
readonly builder_state=/var/lib/homekhelper-builder
readonly generation_credential=/etc/credstore.encrypted/homekhelper-builder-generation.key
readonly response_credential=/etc/credstore.encrypted/homekhelper-builder-response.key
readonly shim_directory="$root/systemctl-injected"
readonly shim="$shim_directory/systemctl"

for path in "$builder_configuration" "$builder_cache" "$builder_state"; do
  [[ ! -e $path && ! -L $path ]] || { printf 'refusing pre-existing builder state: %s\n' "$path" >&2; exit 1; }
done
[[ ! -e $generation_parent && ! -L $generation_parent ]] \
  || { printf 'refusing pre-existing builder generation fixture: %s\n' "$generation_parent" >&2; exit 1; }
for path in "$generation_credential" "$response_credential"; do
  [[ ! -e $path && ! -L $path ]] || {
    printf 'refusing pre-existing builder credential: %s\n' "$path" >&2
    exit 1
  }
done
! systemctl is-active --quiet homekhelper-builder.service
! systemctl is-enabled --quiet homekhelper-builder.service
systemctl is-active --quiet homekhelperd.service
systemctl is-active --quiet homekhelper-privileged.service
printf '%s  %s\n' "$expected_web_archive_sha256" "$web_archive" | sha256sum --check --status
tar --extract --file "$web_archive" --directory "$root" --no-same-owner --no-same-permissions
[[ -f $root/web/index.html && -f $root/web/app.js && -f $root/web/style.css ]] \
  || { echo 'candidate commit web assets are incomplete' >&2; exit 1; }
printf '%s\n' "$candidate_commit" > "$root/web-source-commit"
cleanup_guest() {
  local status=$?
  systemctl disable --now homekhelper-builder.service >/dev/null 2>&1 || true
  systemctl daemon-reload >/dev/null 2>&1 || true
  if ! systemctl is-active --quiet homekhelper-builder.service \
    && ! systemctl is-enabled --quiet homekhelper-builder.service; then
    rm -f -- "$generation_credential" "$response_credential"
    rm -rf -- "$builder_configuration" "$builder_cache" "$builder_state"
    rm -rf -- "$generation_parent"
    systemctl daemon-reload >/dev/null 2>&1 || true
  else
    printf '%s\n' 'builder service remained active/enabled; preserving its config and state for guest recovery' >&2
  fi
  exit "$status"
}
trap cleanup_guest EXIT
report_guest_failure() {
  local status=$1 log
  printf 'builder setup guest E2E failed near line %s (exit %s)\n' "$2" "$status" >&2
  for log in rollback.log success.log legacy-migration.log incomplete-credentials.log; do
    if [[ -f $root/$log ]]; then
      printf '%s\n' "--- $log (last 30 lines) ---" >&2
      tail --lines=30 -- "$root/$log" >&2
    fi
  done
}
trap 'status=$?; report_guest_failure "$status" "$LINENO"' ERR
install --mode 0755 "$setup" "$root/setup.sh"
openssl rand -out "$generation_key" 32
chmod 0600 "$generation_key"
/usr/bin/corec builder-keygen --private-key "$registry_private" --public-key "$registry_public"
chmod 0600 "$registry_private"
chmod 0644 "$registry_public"
install --directory --owner root --group homekhelper-builder --mode 0750 "$generation_parent"
umask 022
(cd -- "$root" && /usr/bin/corec build --output "$generation_parent/base-generation" \
  --daemon /usr/bin/homekhelperd --signing-key "$generation_key" --reproducible)
umask 077
# The generated fixture is public signed payload; give only this temporary copy to the service
# account because builder-import-base deliberately runs without root privileges.
chown --recursive homekhelper-builder:homekhelper-builder "$base_generation"
printf '%s\n' 'guest test stage: signed base generation built.'

mkdir -m 0700 -- "$shim_directory"
cat > "$shim" <<'SHIM'
#!/usr/bin/env bash
if [[ $1 == enable && $2 == --now && $3 == homekhelper-builder.service ]]; then
  /usr/bin/systemctl "$@"
  status=$?
  if (( status == 0 )); then
    printf '%s\n' 'injected builder activation failure after enable/start' >&2
    exit 73
  fi
  exit "$status"
fi
exec /usr/bin/systemctl "$@"
SHIM
chmod 0755 "$shim"
registry_url=https://registry.example.test/index.json
if PATH="$shim_directory:$PATH" \
  "$setup" server --registry-url "$registry_url" --registry-key "$registry_public" \
    --generation-key "$generation_key" --base-generation "$base_generation" \
    >"$root/rollback.log" 2>&1; then
  echo 'builder bootstrap unexpectedly succeeded despite the injected activation failure' >&2
  exit 1
fi
grep --fixed-strings --quiet 'injected builder activation failure' "$root/rollback.log"
[[ ! -e $builder_configuration && ! -L $builder_configuration ]] \
  || { echo 'failed builder bootstrap retained its configuration directory' >&2; exit 1; }
! systemctl is-active --quiet homekhelper-builder.service
! systemctl is-enabled --quiet homekhelper-builder.service
[[ ! -e $builder_state && ! -L $builder_state ]] \
  || { echo 'failed builder bootstrap left the systemd-created StateDirectory behind' >&2; exit 1; }
if [[ -d $builder_cache/bases ]]; then
  mapfile -t base_cache_entries < <(find "$builder_cache/bases" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)
  if [[ -e $builder_cache/bases/.homekhelper-base-import.lock ]]; then
    [[ ${#base_cache_entries[@]} == 1 && ${base_cache_entries[0]} == .homekhelper-base-import.lock ]] \
      || { echo 'failed builder bootstrap retained an imported base alongside its persistent lock' >&2; exit 1; }
    [[ $(stat --format='%U:%G:%a' "$builder_cache/bases/.homekhelper-base-import.lock") == homekhelper-builder:homekhelper-builder:600 ]] \
      || { echo 'failed builder bootstrap left an unsafe persistent import lock' >&2; exit 1; }
  else
    [[ ${#base_cache_entries[@]} == 0 ]] \
      || { echo 'failed builder bootstrap retained an imported base' >&2; exit 1; }
  fi
fi

"$setup" server --registry-url "$registry_url" --registry-key "$registry_public" \
  --generation-key "$generation_key" --base-generation "$base_generation" \
  >"$root/success.log"
systemctl is-enabled --quiet homekhelper-builder.service
systemctl is-active --quiet homekhelper-builder.service
for attempt in {1..60}; do
  if curl --fail --silent --show-error "$builder_health" > "$root/health.json"; then break; fi
  [[ $attempt != 60 ]] || { echo 'builder service health endpoint did not become ready' >&2; exit 1; }
  sleep 1
done
python3 - "$root/health.json" <<'PY'
import json
import sys
health = json.load(open(sys.argv[1], encoding='utf-8'))
assert health['status'] == 'ready', health
assert isinstance(health['cache_entries'], int), health
assert isinstance(health['largest_response_headroom_bytes'], int), health
PY
curl --fail --silent --show-error "$daemon_health" >/dev/null
test "$(stat --format='%U:%G:%a' "$builder_configuration")" = root:homekhelper-builder:750
test "$(stat --format='%U:%G:%a' "$generation_credential")" = root:root:600
test "$(stat --format='%U:%G:%a' "$response_credential")" = root:root:600
! find "$builder_configuration" -maxdepth 1 -type f -name '*.key' -print -quit | grep --quiet .
test "$(stat --format='%U:%G:%a' "$builder_configuration/auth.token")" = homekhelper-builder:homekhelper-builder:600
ss -ltn | grep --fixed-strings --quiet '127.0.0.1:9444'
! ss -ltn | grep --extended-regexp --quiet '0\.0\.0\.0:9444|\*:9444'
printf '%s\n' 'builder setup rollback, enabled service, loopback bind, and health passed.'

# Recreate the previous release's plaintext-key layout and EnvironmentFile overrides. The current
# `server-enable` path must migrate both keys, reload/restart the unit, prove the service reads the
# systemd-private credentials, and only then remove plaintext.
systemd-creds decrypt --with-key=host --name=homekhelper-builder-generation.key \
  "$generation_credential" "$builder_configuration/generation.key"
systemd-creds decrypt --with-key=host --name=homekhelper-builder-response.key \
  "$response_credential" "$builder_configuration/response.key"
chown homekhelper-builder:homekhelper-builder \
  "$builder_configuration/generation.key" "$builder_configuration/response.key"
chmod 0600 "$builder_configuration/generation.key" "$builder_configuration/response.key"
cp -- "$builder_configuration/generation.key" "$root/expected-generation.key"
cp -- "$builder_configuration/response.key" "$root/expected-response.key"
mv -- "$generation_credential" "$root/old-generation.cred"
mv -- "$response_credential" "$root/old-response.cred"
cat >> "$builder_configuration/builder.env" <<EOF
HOMEKHELPER_BUILDER_GENERATION_SIGNING_KEY=$builder_configuration/generation.key
HOMEKHELPER_BUILDER_RESPONSE_SIGNING_KEY=$builder_configuration/response.key
EOF
"$setup" server-enable > "$root/legacy-migration.log"
systemctl is-active --quiet homekhelper-builder.service
systemctl is-enabled --quiet homekhelper-builder.service
curl --fail --silent --show-error "$builder_health" > "$root/migrated-health.json"
python3 - "$root/migrated-health.json" <<'PY'
import json
import sys
assert json.load(open(sys.argv[1], encoding='utf-8'))['status'] == 'ready'
PY
test "$(stat --format='%U:%G:%a' "$generation_credential")" = root:root:600
test "$(stat --format='%U:%G:%a' "$response_credential")" = root:root:600
! test -e "$builder_configuration/generation.key"
! test -e "$builder_configuration/response.key"
! grep --extended-regexp --quiet \
  '^HOMEKHELPER_BUILDER_(GENERATION|RESPONSE)_SIGNING_KEY=' \
  "$builder_configuration/builder.env"
builder_pid=$(systemctl show --property=MainPID --value homekhelper-builder.service)
[[ $builder_pid =~ ^[1-9][0-9]*$ ]]
credential_directory=$(tr '\0' '\n' < "/proc/$builder_pid/environ" \
  | sed -n 's/^CREDENTIALS_DIRECTORY=//p')
[[ -n $credential_directory && -d $credential_directory ]]
cmp -- "$root/expected-generation.key" \
  "$credential_directory/homekhelper-builder-generation.key"
cmp -- "$root/expected-response.key" \
  "$credential_directory/homekhelper-builder-response.key"
printf '%s\n' 'legacy plaintext credentials migrated, loaded by systemd, and removed after health passed.'

# A half-published encrypted credential pair must fail closed before the builder is started.
"$setup" server-disable > "$root/migration-test-disable.log"
mv -- "$response_credential" "$root/incomplete-response.cred"
if "$setup" server-enable > "$root/incomplete-credentials.log" 2>&1; then
  echo 'builder server-enable accepted an incomplete encrypted credential pair' >&2
  exit 1
fi
! systemctl is-active --quiet homekhelper-builder.service
! systemctl is-enabled --quiet homekhelper-builder.service
mv -- "$root/incomplete-response.cred" "$response_credential"
"$setup" server-enable > "$root/migration-test-re-enable.log"
systemctl is-active --quiet homekhelper-builder.service
systemctl is-enabled --quiet homekhelper-builder.service

cat > "$shim" <<'SHIM'
#!/usr/bin/env bash
if [[ $1 == disable && $2 == --now && $3 == homekhelper-builder.service ]]; then
  /usr/bin/systemctl "$@"
  status=$?
  if (( status == 0 )); then
    printf '%s\n' 'injected builder disable failure after stop/disable' >&2
    exit 73
  fi
  exit "$status"
fi
exec /usr/bin/systemctl "$@"
SHIM
chmod 0755 "$shim"
if PATH="$shim_directory:$PATH" "$setup" server-disable > "$root/partial-disable.log" 2>&1; then
  echo 'builder server-disable ignored a partial systemctl failure' >&2
  exit 1
fi
grep --fixed-strings --quiet 'injected builder disable failure after stop/disable' "$root/partial-disable.log"
grep --fixed-strings --quiet 'previous enable/active state was restored' "$root/partial-disable.log"
systemctl is-active --quiet homekhelper-builder.service
systemctl is-enabled --quiet homekhelper-builder.service
test -f "$generation_credential"

"$setup" server-disable > "$root/disable.log"
! systemctl is-active --quiet homekhelper-builder.service
! systemctl is-enabled --quiet homekhelper-builder.service
test -f "$generation_credential"
test -d "$builder_cache/bases"
test -d "$builder_state"
cat > "$shim" <<'SHIM'
#!/usr/bin/env bash
if [[ $1 == enable && $2 == --now && $3 == homekhelper-builder.service ]]; then
  /usr/bin/systemctl "$@"
  status=$?
  if (( status == 0 )); then
    printf '%s\n' 'injected failure after builder service partially activated' >&2
    exit 73
  fi
  exit "$status"
fi
exec /usr/bin/systemctl "$@"
SHIM
chmod 0755 "$shim"
if PATH="$shim_directory:$PATH" "$setup" server-enable > "$root/partial-enable.log" 2>&1; then
  echo 'builder server-enable ignored a partial systemctl activation failure' >&2
  exit 1
fi
grep --fixed-strings --quiet 'injected failure after builder service partially activated' "$root/partial-enable.log"
! systemctl is-active --quiet homekhelper-builder.service
! systemctl is-enabled --quiet homekhelper-builder.service
chmod 0644 "$generation_credential"
if "$setup" server-enable > "$root/rejected-enable.log" 2>&1; then
  echo 'builder server-enable accepted an unsafe signing-key mode' >&2
  exit 1
fi
! systemctl is-active --quiet homekhelper-builder.service
! systemctl is-enabled --quiet homekhelper-builder.service
chmod 0600 "$generation_credential"
"$setup" server-enable > "$root/re-enable.log"
systemctl is-active --quiet homekhelper-builder.service
systemctl is-enabled --quiet homekhelper-builder.service
"$setup" server-disable > "$root/final-disable.log"
printf '%s\n' 'builder server disable/re-enable preserves state and rejects unsafe credentials.'

systemctl disable --now homekhelper-builder.service
rm -rf -- "$builder_configuration" "$builder_cache" "$builder_state"
rm -f -- "$generation_credential" "$response_credential"
systemctl daemon-reload
! systemctl is-active --quiet homekhelper-builder.service
! systemctl is-enabled --quiet homekhelper-builder.service
REMOTE

chmod 0600 "$remote_script"
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$remote_root' '$candidate_commit' '$web_archive_sha256'" < "$remote_script"
cpu2 "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
printf 'Optional builder server bootstrap passed on signed candidate %s.\n' "$candidate_commit"
