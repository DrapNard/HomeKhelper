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

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" -p "$ssh_port" root@127.0.0.1 \
  "PASSWORD_B64=$(printf %q "$password_b64") RUN_ID=$(printf %q "$run_id") bash -s" <<'REMOTE'
set -euo pipefail
password=$(printf %s "$PASSWORD_B64" | base64 --decode)
data=/var/lib/homekhelper/data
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
  rm -rf -- "$data/$source" "$server_root"
  rmdir -- "$mount_point" "$mount_root" 2>/dev/null || true
  smbpasswd -x "$account" >/dev/null 2>&1 || true
  userdel --remove "$account" >/dev/null 2>&1 || true
  [[ -n $jar ]] && rm -f -- "$jar"
}
trap cleanup EXIT
export DEBIAN_FRONTEND=noninteractive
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
install --directory --owner=homekhelper --group=homekhelper --mode=0700 "$data/$source"
printf '%s\n' 'verified SMB backup' > "$data/$source/payload.txt"
chown homekhelper:homekhelper "$data/$source/payload.txt"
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
post upsert "$(python3 - "$plan" "$mount_id" "$source" <<'PY'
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
printf '%s\n' 'verified SMB backup version two' > "$data/$source/payload.txt"
chown homekhelper:homekhelper "$data/$source/payload.txt"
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
printf '%s\n' 'SMB backup VM integration test passed.'
