#!/usr/bin/env bash
# Exercise backup.core through the installed daemon in the disposable Debian VM. This covers the
# local version/retention/restore path; remote SFTP has its own real-server gate. It creates files
# only under /var/lib/homekhelper/data and removes them when complete.
set -euo pipefail

: "${HOMEKHELPER_BACKUP_VM_E2E:?set to 1 to run the disposable local-backup test}"
[[ $HOMEKHELPER_BACKUP_VM_E2E == 1 ]] || { printf '%s\n' 'HOMEKHELPER_BACKUP_VM_E2E must be 1' >&2; exit 2; }
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the disposable VM administrator password}"

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly password_base64=$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "HOMEKHELPER_E2E_PASSWORD_BASE64=$(printf '%q' "$password_base64") bash -s" <<'REMOTE'
set -euo pipefail

readonly password=$(printf %s "$HOMEKHELPER_E2E_PASSWORD_BASE64" | base64 --decode)
readonly source='backup-local-e2e-source'
readonly restored='backup-local-e2e-restored'
readonly destination='backup-local-e2e-destination'
readonly job='backup-local-e2e'
readonly data_root='/var/lib/homekhelper/data'
jar=''
csrf=''
cleanup() {
    if [[ -n $csrf ]]; then
        curl -q --silent --output /dev/null --cookie "$jar" --header "x-csrf-token: $csrf" \
            --header content-type:application/json --data "{\"id\":\"$job\"}" \
            http://127.0.0.1:9080/api/v1/plugins/backup.core/operations/remove || true
    fi
    rm -rf -- "$data_root/$source" "$data_root/$restored" "$data_root/backups/$destination"
    [[ -n $jar ]] && rm -f -- "$jar"
}
trap cleanup EXIT

for attempt in 1 2 3 4 5; do
    curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
    [[ $attempt != 5 ]] || { echo 'HomeKhelper daemon did not become ready' >&2; exit 1; }
    sleep 1
done
install --directory --owner=homekhelper --group=homekhelper --mode=0700 "$data_root/$source"
printf '%s\n' 'version one' > "$data_root/$source/payload.txt"
chown homekhelper:homekhelper "$data_root/$source/payload.txt"

jar=$(mktemp)
bootstrap_status=$(curl -q --silent --output /dev/null --write-out '%{http_code}' \
    --header content-type:application/json --data "$(python3 - "$password" <<'PY'
import json,sys
print(json.dumps({'username':'integration-admin','display_name':'Integration Administrator','password':sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/bootstrap)
test "$bootstrap_status" = 201 || test "$bootstrap_status" = 400
login=$(curl --fail --silent --show-error --cookie-jar "$jar" --header content-type:application/json \
    --data "$(python3 - "$password" <<'PY'
import json,sys
print(json.dumps({'username':'integration-admin','password':sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf %s "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
test -n "$csrf"
post() {
    curl --fail-with-body --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" \
        --header content-type:application/json --data "$2" \
        "http://127.0.0.1:9080/api/v1/plugins/backup.core/operations/$1"
}

post upsert '{"id":"backup-local-e2e","name":"Local backup E2E","source":"backup-local-e2e-source","destination":"backup-local-e2e-destination","enabled":true,"keep_versions":1}' >/dev/null
first=$(post run '{"id":"backup-local-e2e"}')
first_version=$(printf %s "$first" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
[[ $first_version =~ ^[0-9]{20}$ ]]
test "$(cat "$data_root/backups/$destination/$first_version/payload.txt")" = 'version one'

# A distinct version allows retention to remove the previous completed directory.
printf '%s\n' 'version two' > "$data_root/$source/payload.txt"
chown homekhelper:homekhelper "$data_root/$source/payload.txt"
sleep 0.001
second=$(post run '{"id":"backup-local-e2e"}')
second_version=$(printf %s "$second" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
[[ $second_version =~ ^[0-9]{20}$ && $second_version != "$first_version" ]]
printf %s "$second" | grep --quiet '"removed_versions":1'
test ! -e "$data_root/backups/$destination/$first_version"
test "$(cat "$data_root/backups/$destination/$second_version/payload.txt")" = 'version two'

versions=$(post list_versions '{"id":"backup-local-e2e"}')
printf %s "$versions" | python3 -c '
import json,sys
versions=json.load(sys.stdin)
if versions != [{"version":sys.argv[1]}]:
    raise SystemExit(f"unexpected retained versions: {versions!r}")
' "$second_version"
restore=$(post restore "{\"id\":\"$job\",\"version\":\"$second_version\",\"destination\":\"$restored\"}")
printf %s "$restore" | grep --quiet '"files":1'
test "$(cat "$data_root/$restored/payload.txt")" = 'version two'

# Restore is non-overwriting. An existing target must fail rather than modifying it.
if post restore "{\"id\":\"$job\",\"version\":\"$second_version\",\"destination\":\"$restored\"}" >/dev/null 2>&1; then
    echo 'backup restore overwrote an existing managed directory' >&2
    exit 1
fi
test "$(cat "$data_root/$restored/payload.txt")" = 'version two'
REMOTE

printf '%s\n' 'Local backup VM integration test passed.'
