#!/usr/bin/env bash
# Exercise backup.sftp through the installed daemon and a real local OpenSSH SFTP server inside a
# disposable Debian VM. The VM is the only machine modified: no host filesystem, route, mount or
# disk operation is performed. Run tools/install_vm_e2e.sh first so the installed binary contains
# the source revision being tested.
set -euo pipefail

: "${HOMEKHELPER_SFTP_VM_E2E:?set to 1 to run this disposable-VM test}"
[[ $HOMEKHELPER_SFTP_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_SFTP_VM_E2E must be 1' >&2
    exit 2
}
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the disposable VM administrator password}"

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly administrator_password="$HOMEKHELPER_VM_ADMIN_PASSWORD"
readonly run_id="${HOMEKHELPER_SFTP_VM_E2E_RUN_ID:-$$}"
readonly account="hkh-sftp-e2e-$run_id"
readonly source="sftp-e2e-source-$run_id"
readonly plan="sftp-e2e-$run_id"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" root@127.0.0.1 \
    "ACCOUNT=$(printf '%q' "$account") SOURCE=$(printf '%q' "$source") PLAN=$(printf '%q' "$plan") PASSWORD=$(printf '%q' "$administrator_password") bash -s" <<'REMOTE'
set -euo pipefail

readonly state='/var/lib/homekhelper/homekhelper.db'
readonly data_root='/var/lib/homekhelper/data'
readonly ssh_key_file="/tmp/${ACCOUNT}.key"
readonly upload_root="/home/${ACCOUNT}/backup"
readonly sftp_config="/etc/ssh/sshd_config.d/homekhelper-sftp-e2e-${ACCOUNT}.conf"
jar=''
sshd_configured=false
cleanup() {
    rm -f -- "$ssh_key_file" "$ssh_key_file.pub"
    [ -n "$jar" ] && rm -f -- "$jar"
    rm -rf -- "$data_root/$SOURCE"
    rm -f -- "$sftp_config"
    if [ "$sshd_configured" = true ]; then
        systemctl reload ssh.service >/dev/null 2>&1 || true
    fi
    userdel --remove "$ACCOUNT" >/dev/null 2>&1 || true
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet openssh-server
systemctl enable --now ssh.service
# A regular nologin shell writes an error over the SSH channel and corrupts the SFTP protocol.
# Constrain the temporary account in sshd instead: ForceCommand makes it SFTP-only while keeping
# a valid shell solely so OpenSSH can start the session.
useradd --create-home --shell /bin/sh "$ACCOUNT"
install --directory --owner="$ACCOUNT" --group="$ACCOUNT" --mode=0700 "/home/$ACCOUNT/.ssh" "$upload_root"
ssh-keygen -q -t ed25519 -N '' -f "$ssh_key_file"
install --owner="$ACCOUNT" --group="$ACCOUNT" --mode=0600 "$ssh_key_file.pub" "/home/$ACCOUNT/.ssh/authorized_keys"
printf '%s\n' \
    "Match User $ACCOUNT" \
    '  ForceCommand internal-sftp' \
    '  PasswordAuthentication no' \
    '  KbdInteractiveAuthentication no' \
    '  AllowTcpForwarding no' \
    '  X11Forwarding no' \
    '  PermitTTY no' > "$sftp_config"
/usr/sbin/sshd -t
systemctl reload ssh.service
sshd_configured=true

install --directory --owner=homekhelper --group=homekhelper --mode=0700 "$data_root/$SOURCE"
printf 'verified SFTP backup\n' > "$data_root/$SOURCE/payload.txt"
chown homekhelper:homekhelper "$data_root/$SOURCE/payload.txt"
fingerprint=$(ssh-keyscan -T 5 -p 22 -t ed25519 127.0.0.1 2>/dev/null \
    | ssh-keygen -lf - -E sha256 | awk 'NR == 1 { print $2 }')
[[ $fingerprint == SHA256:* ]] || { echo 'could not determine local SFTP host fingerprint' >&2; exit 1; }
runuser -u homekhelper -- /usr/bin/homectl secret put backup.sftp "$PLAN.key" --state-path "$state" < "$ssh_key_file" >/dev/null

for attempt in 1 2 3 4 5; do
    curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
    [ "$attempt" != 5 ] || { echo 'HomeKhelper daemon did not become ready' >&2; exit 1; }
    sleep 1
done
jar=$(mktemp)
# The installer deliberately leaves local authentication uninitialized.  Bootstrap through the
# public one-time route so this test covers the same cookie and CSRF boundary as an operator, and
# remains reusable after another VM suite has already created the disposable account.
bootstrap_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    --header 'content-type: application/json' \
    --data "$(python3 - "$PASSWORD" <<'PY'
import json, sys
print(json.dumps({
    'username': 'integration-admin',
    'display_name': 'Integration Administrator',
    'password': sys.argv[1],
}))
PY
)" http://127.0.0.1:9080/api/v1/auth/bootstrap)
test "$bootstrap_status" = 201 || test "$bootstrap_status" = 400
login=$(curl --fail --silent --show-error --cookie-jar "$jar" --header 'content-type: application/json' \
    --data "$(python3 - "$PASSWORD" <<'PY'
import json, sys
print(json.dumps({'username': 'integration-admin', 'password': sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
post() {
    curl --fail-with-body --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" \
        --header 'content-type: application/json' --data "$2" "http://127.0.0.1:9080/api/v1/plugins/$1"
}
payload=$(python3 - "$PLAN" "$ACCOUNT" "$fingerprint" <<'PY'
import json, sys
plan, account, fingerprint = sys.argv[1:]
print(json.dumps({
  'id': plan, 'name': 'Disposable SFTP verification', 'host': '127.0.0.1', 'port': 22,
  'username': account, 'remote_path': '/home/' + account + '/backup',
  'host_fingerprint': fingerprint, 'credential_secret_key': plan + '.key', 'enabled': True,
}))
PY
)
post 'backup.sftp/operations/upsert' "$payload" >/dev/null
result=$(post 'backup.sftp/operations/run' "$(python3 - "$PLAN" "$SOURCE" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'source': sys.argv[2], 'max_bytes': 1048576}))
PY
)")
printf '%s' "$result" | grep --quiet '"files":1'
test "$(cat "$upload_root/$SOURCE/payload.txt")" = 'verified SFTP backup'
post 'backup.sftp/operations/remove' "$(python3 - "$PLAN" <<'PY'
import json,sys
print(json.dumps({'id':sys.argv[1]}))
PY
)" >/dev/null
REMOTE

printf '%s\n' 'SFTP VM integration test passed.'
