#!/usr/bin/env bash
# Exercise SMB and NFS in an already provisioned disposable VM only.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" 'bash -s' <<REMOTE
set -euo pipefail
jar="\$(mktemp)"
csrf=''
smb_user='hkh-e2e'
smb_secret_key='hkh-e2e-password'
smb_id='integration-smb-e2e'
nfs_id='integration-nfs-e2e'
shares='/srv/homekhelper/shares'
nfs_mount='/mnt/homekhelper-nfs-e2e'
samba_main='/etc/samba/smb.conf'
samba_include='include = /etc/samba/smb.conf.d/homekhelper.conf'
samba_marker='# HomeKhelper disposable E2E include'
samba_include_added=false
cleanup() {
  umount "\$nfs_mount" 2>/dev/null || true
  rmdir "\$nfs_mount" 2>/dev/null || true
  smbpasswd -x "\$smb_user" >/dev/null 2>&1 || true
  userdel "\$smb_user" >/dev/null 2>&1 || true
  if [ -n "\$csrf" ]; then
    for id in "\$smb_id" "\$nfs_id"; do
      curl -q --silent --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"id\":\"\$id\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove || true
    done
  fi
  if [ "\$samba_include_added" = true ]; then
    sed -i "\\|^\$samba_marker\\$|d;\\|^\$samba_include\\$|d" "\$samba_main"
    systemctl reload smbd 2>/dev/null || true
  fi
  rm -f -- "\$jar"
  rmdir "\$shares/\$smb_id" 2>/dev/null || true
  rmdir "\$shares/\$nfs_id" 2>/dev/null || true
}
trap cleanup EXIT
# The base installer intentionally does not install optional share providers.  This disposable
# VM test installs the real Debian providers before exercising the helper-managed config flow.
# No package or service on the host is touched.
export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet samba samba-common-bin smbclient nfs-common nfs-kernel-server
systemctl enable --now smbd nfs-server
digest_or_absent() {
  if [[ -e \$1 ]]; then
    sha256sum "\$1"
  else
    printf '%s\n' absent
  fi
}
test ! -e "\$shares/\$smb_id"
test ! -e "\$shares/\$nfs_id"
! id --user "\$smb_user" >/dev/null 2>&1
if ! grep --fixed-strings --quiet "\$samba_include" "\$samba_main"; then
  printf '\n%s\n%s\n' "\$samba_marker" "\$samba_include" >> "\$samba_main"
  samba_include_added=true
fi
bootstrap_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --header 'content-type: application/json' --data '{"username":"integration-admin","display_name":"Integration Administrator","password":"${HOMEKHELPER_VM_ADMIN_PASSWORD}"}' http://127.0.0.1:9080/api/v1/auth/bootstrap)
# Bootstrap deliberately returns a generic rejection once local authentication is initialized,
# rather than exposing account state. A later login still verifies the known test credentials.
test "\$bootstrap_status" = 201 || test "\$bootstrap_status" = 400
login=\$(curl -q --fail --silent --show-error --cookie-jar "\$jar" --header 'content-type: application/json' --data '{"username":"integration-admin","password":"${HOMEKHELPER_VM_ADMIN_PASSWORD}"}' http://127.0.0.1:9080/api/v1/auth/login)
csrf=\$(printf '%s' "\$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
test -n "\$csrf"
exports_file='/etc/exports.d/homekhelper.exports'
exports_before=\$(digest_or_absent "\$exports_file")
unsafe_nfs_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' \
  --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' \
  --data '{"id":"unsafe-nfs-e2e","name":"Unsafe NFS E2E","path":"unsafe-nfs-e2e","protocol":"nfs","read_only":true,"allowed_clients":["*"]}' \
  http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert)
test "\$unsafe_nfs_status" = 400
test "\$exports_before" = "\$(digest_or_absent "\$exports_file")"
test ! -e "\$shares/unsafe-nfs-e2e"
samba_before=\$(digest_or_absent /etc/samba/smb.conf.d/homekhelper.conf)
unsafe_smb_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' \
  --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' \
  --data '{"id":"unsafe-smb-e2e","name":"Unsafe]\ninclude = /etc/shadow","path":"unsafe-smb-e2e","protocol":"smb","read_only":true,"allowed_clients":[]}' \
  http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert)
test "\$unsafe_smb_status" = 400
test "\$samba_before" = "\$(digest_or_absent /etc/samba/smb.conf.d/homekhelper.conf)"
test ! -e "\$shares/unsafe-smb-e2e"
useradd --system --groups homekhelper --home-dir /nonexistent --shell /usr/sbin/nologin "\$smb_user"
install --directory --owner "\$smb_user" --group "\$smb_user" --mode 0700 "\$shares/\$smb_id"
install --directory --owner root --group homekhelper --mode 0750 "\$shares/\$nfs_id"
smb_password=\$(openssl rand -base64 24 | tr -d '\n' | tr '/+' 'AZ')
# The password is written as the daemon account into SecretStore, then resolved only transiently
# by the share plugin. This test must not provision Samba directly with smbpasswd.
printf '%s' "\$smb_password" | runuser -u homekhelper -- /usr/bin/homectl secret put shares.samba "\$smb_secret_key" --state-path /var/lib/homekhelper/homekhelper.db >/dev/null
curl -q --fail --silent --show-error --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_user\",\"password_secret_key\":\"\$smb_secret_key\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert_samba_account
missing_samba_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"missing-samba-e2e\",\"password_secret_key\":\"\$smb_secret_key\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert_samba_account)
test "\$missing_samba_status" = 200
missing_samba_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{"username":"missing-samba-e2e"}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/provision_samba_account)
test "\$missing_samba_status" = 400
! pdbedit -L -u missing-samba-e2e >/dev/null 2>&1
curl -q --fail --silent --show-error --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_user\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/provision_samba_account
curl -q --fail --silent --show-error --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"id\":\"\$smb_id\",\"name\":\"Integration SMB E2E\",\"path\":\"\$smb_id\",\"protocol\":\"smb\",\"read_only\":false,\"allowed_clients\":[\"127.0.0.1\"],\"allowed_users\":[\"\$smb_user\"]}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert
testparm --suppress-prompt >/dev/null
printf '%s\n' 'SMB configuration passed.'
smbclient "//127.0.0.1/Integration SMB E2E" -m SMB3 -U "\$smb_user%\$smb_password" -c 'ls' >/dev/null
if smbclient "//127.0.0.1/Integration SMB E2E" -m SMB3 -U "\$smb_user%wrong-password" -c 'ls' >/dev/null 2>&1; then
  echo 'SMB accepted an invalid account password' >&2
  exit 1
fi
printf '%s\n' 'SMB provider passed.'
curl -q --fail --silent --show-error --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"id\":\"\$nfs_id\",\"name\":\"Integration NFS E2E\",\"path\":\"\$nfs_id\",\"protocol\":\"nfs\",\"read_only\":true,\"allowed_clients\":[\"127.0.0.1\"]}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert
exportfs -v | grep --fixed-strings --quiet "\$shares/\$nfs_id"
printf '%s\n' 'NFS export passed.'
install --directory --mode 0700 "\$nfs_mount"
mount -t nfs -o vers=3,ro 127.0.0.1:"\$shares/\$nfs_id" "\$nfs_mount"
findmnt --noheadings --output FSTYPE --target "\$nfs_mount" | grep --fixed-strings --quiet nfs
REMOTE
printf '%s\n' 'SMB/NFS VM integration test passed.'
