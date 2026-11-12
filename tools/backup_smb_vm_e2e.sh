#!/usr/bin/env bash
# Exercise backup.smb over a real temporary CIFS mount in an already provisioned disposable VM.
# Samba, mount credentials and all test files remain inside the guest.
set -euo pipefail
: "$HOMEKHELPER_BACKUP_SMB_VM_E2E"
[[ $HOMEKHELPER_BACKUP_SMB_VM_E2E == 1 ]] || { echo 'set HOMEKHELPER_BACKUP_SMB_VM_E2E=1' >&2; exit 2; }
: "$HOMEKHELPER_VM_ROOT"
: "$HOMEKHELPER_VM_ADMIN_PASSWORD"
vm_root="$HOMEKHELPER_VM_ROOT"
ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
password_b64=$(printf %s "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')
run_id="${HOMEKHELPER_BACKUP_SMB_VM_E2E_RUN_ID:-$$}"
host_tmp_available_kib=$(df -Pk /tmp | awk 'NR == 2 {print $4}')
(( host_tmp_available_kib >= 2 * 1024 * 1024 )) || {
  printf 'SMB VM test needs at least 2 GiB free on host /tmp; found %s KiB.\n' \
    "$host_tmp_available_kib" >&2
  exit 1
}
ssh_log=$(mktemp)
trap 'rm -f -- "$ssh_log"' EXIT
if bash -Eeuo pipefail -c \
  'on_error() { exit "$3"; }; trap '\''on_error "$LINENO" "$BASH_COMMAND" "$?"'\'' ERR; false' \
  >/dev/null 2>&1; then
  printf '%s\n' 'ERR trap self-test unexpectedly accepted a failing assertion.' >&2
  exit 1
else
  err_trap_status=$?
  test "$err_trap_status" = 1 || {
    printf 'ERR trap self-test returned %s instead of preserving status 1.\n' \
      "$err_trap_status" >&2
    exit 1
  }
fi

if ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" -p "$ssh_port" root@127.0.0.1 \
  "PASSWORD_B64=$(printf %q "$password_b64") RUN_ID=$(printf %q "$run_id") bash -s" >"$ssh_log" 2>&1 <<'REMOTE'
set -euo pipefail
password=$(printf %s "$PASSWORD_B64" | base64 --decode)
data=/var/lib/homekhelper/data
files=/var/lib/homekhelper/files
source=backup-smb-source-$RUN_ID
mount_id=backup-smb-mount-$RUN_ID
plan=backup-smb-plan-$RUN_ID
account=hkh-smb-backup-$RUN_ID
server_root=/srv/homekhelper-backup-smb-$RUN_ID
mount_root=$data/smb-mounts
mount_point=$mount_root/$mount_id
credentials=/run/homekhelper-backup-smb-$RUN_ID.credentials
fragment=/etc/samba/smb.conf.d/homekhelper-backup-smb-$RUN_ID.conf
main=/etc/samba/smb.conf
marker="# HomeKhelper backup.smb E2E $RUN_ID"
include="include = $fragment"
jar=''
csrf=''
mounted=false
included=false
response=''
cleanup() {
  if [[ -n $csrf ]]; then
    curl -q --silent --output /dev/null --cookie "$jar" --header "x-csrf-token: $csrf" \
      --header content-type:application/json --data "{\"id\":\"$plan\"}" \
      http://127.0.0.1:9080/api/v1/plugins/backup.smb/operations/remove || true
  fi
  [[ $mounted == true ]] && umount "$mount_point" || true
  rm -f -- "$credentials" "$fragment"
  if [[ $included == true ]]; then
    sed -i "\\|^$marker\\$|d;\\|^$include\\$|d" "$main"
    systemctl reload smbd.service >/dev/null 2>&1 || true
  fi
  rm -rf -- "$data/$source" "$files/$source" "$server_root"
  rm -rf -- "$files/backup-smb-restored-$RUN_ID" "$files/backup-smb-tampered-$RUN_ID"
  rmdir -- "$mount_point" "$mount_root" 2>/dev/null || true
  smbpasswd -x "$account" >/dev/null 2>&1 || true
  userdel --remove "$account" >/dev/null 2>&1 || true
  [[ -n $jar ]] && rm -f -- "$jar"
  [[ -n $response ]] && rm -f -- "$response"
}
on_error() {
  status=$3
  printf 'SMB runtime check failed at guest line %s (exit %s), command: %.500s\n' \
    "$1" "$status" "$2" >&2
  if [[ -n $response && -s $response ]]; then
    printf 'Last HTTP response (first 2048 bytes): ' >&2
    head -c 2048 -- "$response" >&2
    printf '\n' >&2
  fi
  exit "$status"
}
trap 'on_error "$LINENO" "$BASH_COMMAND" "$?"' ERR
trap cleanup EXIT
export DEBIAN_FRONTEND=noninteractive
guest_root_available_kib=$(df -Pk / | awk 'NR == 2 {print $4}')
if (( guest_root_available_kib < 2 * 1024 * 1024 )); then
  printf 'SMB test needs at least 2 GiB free in the guest before Samba; found %s KiB.\n' \
    "$guest_root_available_kib" >&2
  exit 1
fi
printf 'Guest free space before Samba installation: %s KiB.\n' "$guest_root_available_kib"
apt-get update --quiet
apt-get install --yes --quiet samba samba-common-bin cifs-utils
systemctl enable --now smbd.service

# The credential is consumed only by mount.cifs from a root-only temporary file. backup.smb sees
# an already mounted root and its inspector must reject a normal directory.
useradd --system --create-home --shell /usr/sbin/nologin "$account"
install --directory --owner="$account" --group="$account" --mode=0700 "$server_root"
smb_password=$(openssl rand -base64 24 | tr -d '\n' | tr '/+' 'AZ')
printf '%s\n%s\n' "$smb_password" "$smb_password" | smbpasswd -a -s "$account"
cat > "$fragment" <<CONF
[$mount_id]
  path = $server_root
  read only = no
  browseable = no
  valid users = $account
  force user = $account
  force group = $account
CONF
if ! grep --fixed-strings --quiet "$include" "$main"; then
  printf '\n%s\n%s\n' "$marker" "$include" >> "$main"
  included=true
fi
testparm --suppress-prompt >/dev/null
systemctl reload smbd.service
install --directory --owner=homekhelper --group=homekhelper --mode=0700 "$files/$source"
printf '%s\n' 'verified SMB backup' > "$files/$source/payload.txt"
chown homekhelper:homekhelper "$files/$source/payload.txt"
install --directory --owner=homekhelper --group=homekhelper --mode=0750 "$mount_root" "$mount_point"
umask 077
printf 'username=%s\npassword=%s\n' "$account" "$smb_password" > "$credentials"
mount -t cifs "//127.0.0.1/$mount_id" "$mount_point" \
  -o "credentials=$credentials,vers=3.0,uid=$(id -u homekhelper),gid=$(id -g homekhelper),file_mode=0600,dir_mode=0700,nosuid,nodev,noexec"
mounted=true
findmnt --noheadings --output FSTYPE --target "$mount_point" | grep --extended-regexp --quiet '^(cifs|smb3)$'
rm -f -- "$credentials"

for attempt in 1 2 3 4 5; do
  curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null && break
  [[ $attempt != 5 ]] || { echo 'daemon not ready' >&2; exit 1; }
  sleep 1
done
jar=$(mktemp)
response=$(mktemp)
bootstrap=$(curl --silent --output /dev/null --write-out '%{http_code}' --header content-type:application/json \
  --data "$(python3 - "$password" <<'PY'
import json,sys
print(json.dumps({'username':'integration-admin','display_name':'Integration Administrator','password':sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/bootstrap)
test "$bootstrap" = 201 || test "$bootstrap" = 400
login=$(curl --fail --silent --cookie-jar "$jar" --header content-type:application/json \
  --data "$(python3 - "$password" <<'PY'
import json,sys
print(json.dumps({'username':'integration-admin','password':sys.argv[1]}))
PY
)" http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf %s "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
post() {
  curl --fail-with-body --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" \
    --header content-type:application/json --data "$2" \
    "http://127.0.0.1:9080/api/v1/plugins/backup.smb/operations/$1"
}
post_status() {
  curl --silent --show-error --output "$response" --write-out '%{http_code}' \
    --cookie "$jar" --header "x-csrf-token: $csrf" \
    --header content-type:application/json --data "$2" \
    "http://127.0.0.1:9080/api/v1/plugins/backup.smb/operations/$1"
}
post upsert "$(python3 - "$plan" "$mount_id" "files/$source" <<'PY'
import json,sys
plan,mount,source=sys.argv[1:]
print(json.dumps({'id':plan,'name':'Disposable SMB verification','mount_id':mount,
 'source':source,'destination':'homekhelper/backups','enabled':True,'keep_versions':1}))
PY
)" >/dev/null
first=$(post run "{\"id\":\"$plan\"}")
one=$(printf %s "$first" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
[[ $one =~ ^[0-9]{20}$ ]]
test "$(cat "$server_root/homekhelper/backups/$one/payload.txt")" = 'verified SMB backup'
verified=$(post verify "{\"id\":\"$plan\",\"version\":\"$one\"}")
printf %s "$verified" | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["verified"] is True and r["files"] == 1'
restored="$files/backup-smb-restored-$RUN_ID"
restored_result=$(post restore "$(python3 - "$plan" "$one" "files/backup-smb-restored-$RUN_ID" <<'PY'
import json,sys
print(json.dumps({'id':sys.argv[1],'version':sys.argv[2],'destination':sys.argv[3]}))
PY
)")
printf %s "$restored_result" | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["files_restored"] == 1 and r["overwrite_policy"] == "never"'
test "$(cat "$restored/payload.txt")" = 'verified SMB backup'
source_bytes=$(stat --format=%s "$files/$source/payload.txt")
restored_bytes=$(stat --format=%s "$restored/payload.txt")
test "$restored_bytes" = "$source_bytes"
cmp --silent "$files/$source/payload.txt" "$restored/payload.txt"
python3 - "$files/$source/payload.txt" "$restored/payload.txt" <<'PY'
import hashlib, pathlib, sys
source = pathlib.Path(sys.argv[1]).read_bytes()
restored = pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(restored).digest() == hashlib.sha256(source).digest()
PY
printf %s "$restored_result" | python3 -c \
  'import json,sys; r=json.load(sys.stdin); assert r["bytes_restored"] == int(sys.argv[1])' \
  "$source_bytes"
overwrite_status=$(post_status restore "$(python3 - "$plan" "$one" "files/backup-smb-restored-$RUN_ID" <<'PY'
import json,sys
print(json.dumps({'id':sys.argv[1],'version':sys.argv[2],'destination':sys.argv[3]}))
PY
)")
test "$overwrite_status" = 400
python3 - "$response" <<'PY'
import json,sys
error = json.load(open(sys.argv[1], encoding='utf-8'))['error']
assert 'SMB restore destination exists; overwrite is not supported' in error, error
PY
test "$(cat "$restored/payload.txt")" = 'verified SMB backup'
test -z "$(find "$files" -maxdepth 1 -type d \
  \( -name ".backup-smb-restored-$RUN_ID.homekhelper-smb-restore-*.staging" \
     -o -name ".backup-smb-tampered-$RUN_ID.homekhelper-smb-restore-*.staging" \) \
  -print -quit)"
printf '%s\n' 'tampered SMB backup' | runuser -u homekhelper -- \
  tee "$mount_point/homekhelper/backups/$one/payload.txt" >/dev/null
sync -f "$mount_point/homekhelper/backups/$one/payload.txt"
test "$(cat "$mount_point/homekhelper/backups/$one/payload.txt")" = 'tampered SMB backup'
verify_tampered_status=$(post_status verify "{\"id\":\"$plan\",\"version\":\"$one\"}")
test "$verify_tampered_status" = 400
python3 - "$response" <<'PY'
import json,sys
error = json.load(open(sys.argv[1], encoding='utf-8'))['error']
assert 'SMB backup integrity verification failed' in error, error
PY
tampered_restore_status=$(post_status restore "$(python3 - "$plan" "$one" "files/backup-smb-tampered-$RUN_ID" <<'PY'
import json,sys
print(json.dumps({'id':sys.argv[1],'version':sys.argv[2],'destination':sys.argv[3]}))
PY
)")
test "$tampered_restore_status" = 400
python3 - "$response" <<'PY'
import json,sys
error = json.load(open(sys.argv[1], encoding='utf-8'))['error']
assert 'SMB backup integrity verification failed' in error, error
PY
test ! -e "$files/backup-smb-tampered-$RUN_ID"
test -z "$(find "$files" -maxdepth 1 -type d \
  -name ".backup-smb-tampered-$RUN_ID.homekhelper-smb-restore-*.staging" \
  -print -quit)"
printf '%s\n' 'verified SMB backup version two' > "$files/$source/payload.txt"
chown homekhelper:homekhelper "$files/$source/payload.txt"
sleep 0.001
second=$(post run "{\"id\":\"$plan\"}")
two=$(printf %s "$second" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
[[ $two =~ ^[0-9]{20} && $two != "$one" ]]
printf %s "$second" | grep --quiet '"removed_versions":1'
test ! -e "$server_root/homekhelper/backups/$one"
test "$(cat "$server_root/homekhelper/backups/$two/payload.txt")" = 'verified SMB backup version two'
versions=$(post list_versions "{\"id\":\"$plan\"}")
printf %s "$versions" | python3 -c 'import json,sys; assert json.load(sys.stdin)==[{"version":sys.argv[1]}]' "$two"
REMOTE
then
  cat -- "$ssh_log"
else
  status=$?
  printf 'SMB guest SSH failed (exit %s); last 8192 output bytes follow:\n' "$status" >&2
  tail -c 8192 -- "$ssh_log" >&2
  printf '\n' >&2
  exit "$status"
fi
printf '%s\n' 'SMB backup VM integration test passed.'
