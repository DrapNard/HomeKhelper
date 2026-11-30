#!/usr/bin/env bash
# Exercise SMB and NFS in an already provisioned disposable VM only.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly run_samba_browser_e2e="${HOMEKHELPER_RUN_SAMBA_BROWSER_E2E:-0}"
readonly source_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"
readonly admin_password_b64="$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')"
readonly remote_browser_dir="/tmp/homekhelper-shares-browser-e2e-$(id -u)-$$"

if [[ "$run_samba_browser_e2e" != 0 && "$run_samba_browser_e2e" != 1 ]]; then
  printf '%s\n' 'HOMEKHELPER_RUN_SAMBA_BROWSER_E2E must be 0 or 1.' >&2
  exit 2
fi

# This test installs packages, changes systemd service state and temporarily replaces guest
# executables. Never allow its root SSH session to target a host or an arbitrary remote server.
if [[ "$ssh_host" != 127.0.0.1 || "$ssh_target" != root@127.0.0.1 ]]; then
  printf '%s\n' 'shares-vm-e2e only supports root SSH through the 127.0.0.1 guest port-forward.' >&2
  exit 1
fi
if [[ ! "$ssh_port" =~ ^[0-9]+$ ]] || (( ssh_port < 1 || ssh_port > 65535 )); then
  printf '%s\n' 'HOMEKHELPER_VM_SSH_PORT must be a valid TCP port.' >&2
  exit 1
fi

if [[ "$run_samba_browser_e2e" == 1 ]]; then
  ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" \
    "$ssh_target" "install --directory --mode 0700 '$remote_browser_dir'"
  scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$source_root/tools/samba_account_browser_e2e.py" \
    "$source_root/tools/ui_browser_vm_e2e.py" "$ssh_target:$remote_browser_dir/"
fi

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" 'bash -s' <<REMOTE
set -euo pipefail
run_samba_browser_e2e='$run_samba_browser_e2e'
remote_browser_dir='$remote_browser_dir'
virt=\$(systemd-detect-virt --vm)
case \$virt in qemu|kvm) ;; *) echo 'refusing to mutate a non-QEMU/KVM guest' >&2; exit 1 ;; esac
. /etc/os-release
test "\$ID" = debian && test "\$VERSION_ID" = 13
test -x /usr/bin/homekhelperd
test -x /usr/bin/homekhelper-privileged
systemctl is-active --quiet homekhelperd.service
systemctl is-active --quiet homekhelper-privileged.service
admin_password_b64='${admin_password_b64}'
admin_password=\$(printf '%s' "\$admin_password_b64" | base64 --decode)
unset admin_password_b64
jar="\$(mktemp)"
csrf=''
smb_user='hkh-e2e'
smb_secret_key='hkh-e2e-password'
smb_rotated_secret_key='hkh-e2e-password-rotated'
smb_rotated_password=''
smb_ui_user='hkh-ui-e2e'
smb_ui_missing_user='hkh-ui-e2e-missing'
smb_ui_secret_key='hkh-ui-e2e-password'
smb_ui_rotated_secret_key='hkh-ui-e2e-password-next'
smb_ui_user_created=false
smb_auth_file="\$(mktemp)"
wrong_smb_auth_file="\$(mktemp)"
smb_response_file="\$(mktemp)"
smb_id='integration-smb-e2e'
failed_smb_id='integration-smb-failed'
nfs_id='integration-nfs-e2e'
nfs_failed_id='integration-nfs-reload-failed'
invalid_nfs_id='integration-nfs-invalid-cidr'
testparm_failure_id='integration-smb-testparm-failure'
unsafe_smb_user_id='integration-smb-unsafe-user'
missing_smb_user_id='integration-smb-missing-account'
shares='/srv/homekhelper/shares'
nfs_mount='/mnt/homekhelper-nfs-e2e'
samba_main='/etc/samba/smb.conf'
samba_include='include = /etc/samba/homekhelper.d/shares.conf'
samba_marker='# HomeKhelper disposable E2E include'
samba_include_added=false
smbd_stopped=false
testparm_real=''
testparm_original=''
testparm_failure_marker='/run/homekhelper-e2e-testparm-fail'
nfs_reload_marker='/run/homekhelper-e2e-exportfs-fail'
pdbedit_real=''
pdbedit_original=''
smbpasswd_real=''
smbpasswd_original=''
exportfs_real=''
exportfs_original=''
cleanup() {
  if [ "\$run_samba_browser_e2e" = 1 ] && [ -d "\$shares/\$smb_id" ]; then
    chmod 0700 "\$shares/\$smb_id" || true
  fi
  if [ "\$run_samba_browser_e2e" = 1 ] && [ "\$smb_ui_user_created" = true ]; then
    if [ -n "\$csrf" ]; then
      curl -q --silent --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"id\":\"\$smb_id\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove || true
      curl -q --silent --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_ui_user\",\"confirmation\":\"remove-samba-account:\$smb_ui_user\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove_samba_account || true
      curl -q --silent --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_ui_missing_user\",\"confirmation\":\"remove-samba-account:\$smb_ui_missing_user\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove_samba_account || true
    fi
    smbpasswd -x "\$smb_ui_user" >/dev/null 2>&1 || true
    userdel "\$smb_ui_user" >/dev/null 2>&1 || true
    runuser -u homekhelper -- /usr/bin/homectl secret delete shares.samba "\$smb_ui_rotated_secret_key" --state-path /var/lib/homekhelper/homekhelper.db --i-understand-this-deletes-the-secret >/dev/null 2>&1 || true
    runuser -u homekhelper -- /usr/bin/homectl secret delete shares.samba "\$smb_ui_secret_key" --state-path /var/lib/homekhelper/homekhelper.db --i-understand-this-deletes-the-secret >/dev/null 2>&1 || true
  fi
  rm -f -- "\$testparm_failure_marker"
  rm -f -- "\$nfs_reload_marker"
  if [ -n "\$testparm_original" ] && [ -e "\$testparm_original" ]; then
    mv -f -- "\$testparm_original" "\$testparm_real"
    testparm_original=''
  fi
  if [ -n "\$pdbedit_original" ] && [ -e "\$pdbedit_original" ]; then
    mv -f -- "\$pdbedit_original" "\$pdbedit_real"
    pdbedit_original=''
  fi
  if [ -n "\$smbpasswd_original" ] && [ -e "\$smbpasswd_original" ]; then
    mv -f -- "\$smbpasswd_original" "\$smbpasswd_real"
    smbpasswd_original=''
  fi
  if [ -n "\$exportfs_original" ] && [ -e "\$exportfs_original" ]; then
    mv -f -- "\$exportfs_original" "\$exportfs_real"
    exportfs_original=''
  fi
  if [ "\$smbd_stopped" = true ]; then
    systemctl start smbd 2>/dev/null || true
  fi
  umount "\$nfs_mount" 2>/dev/null || true
  rmdir "\$nfs_mount" 2>/dev/null || true
  if [ -n "\$csrf" ]; then
    for id in "\$smb_id" "\$failed_smb_id" "\$nfs_id" "\$nfs_failed_id" "\$invalid_nfs_id" \
      "\$testparm_failure_id" "\$unsafe_smb_user_id" "\$missing_smb_user_id"; do
      curl -q --silent --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"id\":\"\$id\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove || true
    done
    curl -q --silent --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_user\",\"confirmation\":\"remove-samba-account:\$smb_user\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove_samba_account || true
  fi
  smbpasswd -x "\$smb_user" >/dev/null 2>&1 || true
  userdel "\$smb_user" >/dev/null 2>&1 || true
  runuser -u homekhelper -- /usr/bin/homectl secret delete shares.samba "\$smb_secret_key" --state-path /var/lib/homekhelper/homekhelper.db --i-understand-this-deletes-the-secret >/dev/null 2>&1 || true
  runuser -u homekhelper -- /usr/bin/homectl secret delete shares.samba "\$smb_rotated_secret_key" --state-path /var/lib/homekhelper/homekhelper.db --i-understand-this-deletes-the-secret >/dev/null 2>&1 || true
  if [ "\$samba_include_added" = true ]; then
    sed -i "\\|^\$samba_marker\\$|d;\\|^\$samba_include\\$|d" "\$samba_main"
    systemctl reload smbd 2>/dev/null || true
  fi
  rm -f -- "\$jar" "\$smb_auth_file" "\$wrong_smb_auth_file" "\$smb_response_file"
  rmdir "\$shares/\$smb_id" 2>/dev/null || true
  rmdir "\$shares/\$failed_smb_id" 2>/dev/null || true
  rmdir "\$shares/\$nfs_id" 2>/dev/null || true
  rmdir "\$shares/\$nfs_failed_id" 2>/dev/null || true
  rmdir "\$shares/\$invalid_nfs_id" 2>/dev/null || true
  rmdir "\$shares/\$testparm_failure_id" 2>/dev/null || true
  rmdir "\$shares/\$unsafe_smb_user_id" 2>/dev/null || true
  rmdir "\$shares/\$missing_smb_user_id" 2>/dev/null || true
  case "\$remote_browser_dir" in /tmp/homekhelper-shares-browser-e2e-*) rm -rf -- "\$remote_browser_dir" ;; esac
}
trap 'status=\$?; printf "shares VM E2E failed at remote script line %s (status %s)\\n" "\$LINENO" "\$status" >&2' ERR
trap cleanup EXIT
# The base installer intentionally does not install optional share providers. The normal
# integration mode provisions them in the disposable guest. The browser mode is strictly
# offline: it requires the providers and browser to already be installed and never runs apt.
# No package or service on the host is touched.
if [ "\$run_samba_browser_e2e" = 1 ]; then
  for executable in /usr/sbin/smbd /usr/bin/smbpasswd /usr/bin/pdbedit /usr/bin/smbclient \
    /usr/sbin/exportfs /usr/sbin/mount.nfs /usr/bin/chromium /usr/bin/python3; do
    test -x "\$executable" || {
      printf 'Offline Samba browser E2E requires %s already installed in the guest.\\n' "\$executable" >&2
      exit 1
    }
  done
else
  export DEBIAN_FRONTEND=noninteractive
  apt-get update --quiet
  apt-get install --yes --quiet samba samba-common-bin smbclient nfs-common nfs-kernel-server
fi
install --directory --owner root --group root --mode 0755 /etc/samba/homekhelper.d
systemctl enable --now smbd nfs-server
digest_or_absent() {
  if [[ -e \$1 ]]; then
    sha256sum "\$1"
  else
    printf '%s\n' absent
  fi
}
test ! -e "\$shares/\$smb_id"
test ! -e "\$shares/\$failed_smb_id"
test ! -e "\$shares/\$nfs_id"
! id --user "\$smb_user" >/dev/null 2>&1
if ! grep --fixed-strings --quiet "\$samba_include" "\$samba_main"; then
  printf '\n%s\n%s\n' "\$samba_marker" "\$samba_include" >> "\$samba_main"
  samba_include_added=true
fi
bootstrap_payload=\$(printf '%s' "\$admin_password" | python3 -c 'import json,sys; print(json.dumps({"username":"integration-admin","display_name":"Integration Administrator","password":sys.stdin.read()}))')
login_payload=\$(printf '%s' "\$admin_password" | python3 -c 'import json,sys; print(json.dumps({"username":"integration-admin","password":sys.stdin.read()}))')
login_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --header 'content-type: application/json' --data "\$login_payload" http://127.0.0.1:9080/api/v1/auth/login)
if [ "\$login_status" != 200 ]; then
  test "\$login_status" = 401 || {
    printf 'Initial integration-admin login returned unexpected HTTP %s.\n' "\$login_status" >&2
    exit 1
  }
  bootstrap_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --header 'content-type: application/json' --data "\$bootstrap_payload" http://127.0.0.1:9080/api/v1/auth/bootstrap)
  if [ "\$bootstrap_status" = 201 ]; then
    printf '%s\n' 'Disposable integration administrator bootstrapped.'
  elif [ "\$bootstrap_status" = 400 ]; then
    # Reused disposable guests may already have a different test password. Reset only this
    # named integration account through the root-only local recovery CLI; never clear the DB.
    if ! printf '%s' "\$admin_password" | /usr/bin/homectl recovery reset-password integration-admin --state-path /var/lib/homekhelper/homekhelper.db --i-understand-this-resets-local-access >/dev/null; then
      printf '%s\n' 'Bootstrap was already closed and local integration-admin recovery failed.' >&2
      exit 1
    fi
    printf '%s\n' 'Existing integration administrator password reset inside disposable VM.'
  else
    printf 'Integration-admin bootstrap returned unexpected HTTP %s.\n' "\$bootstrap_status" >&2
    exit 1
  fi
  login_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --header 'content-type: application/json' --data "\$login_payload" http://127.0.0.1:9080/api/v1/auth/login)
  test "\$login_status" = 200 || {
    printf 'Integration-admin login after setup returned HTTP %s.\n' "\$login_status" >&2
    exit 1
  }
fi
login=\$(curl -q --fail --silent --show-error --cookie-jar "\$jar" --header 'content-type: application/json' --data "\$login_payload" http://127.0.0.1:9080/api/v1/auth/login)
unset bootstrap_payload login_payload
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
invalid_nfs_cidr_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' \\
  --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' \\
  --data '{"id":"integration-nfs-invalid-cidr","name":"Invalid NFS CIDR E2E","path":"integration-nfs-invalid-cidr","protocol":"nfs","read_only":true,"allowed_clients":["192.0.2.0/999"]}' \\
  http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert)
test "\$invalid_nfs_cidr_status" = 400
test "\$exports_before" = "\$(digest_or_absent "\$exports_file")"
test ! -e "\$shares/integration-nfs-invalid-cidr"
samba_before=\$(digest_or_absent /etc/samba/homekhelper.d/shares.conf)
unsafe_smb_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' \
  --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' \
  --data '{"id":"unsafe-smb-e2e","name":"Unsafe]\ninclude = /etc/shadow","path":"unsafe-smb-e2e","protocol":"smb","read_only":true,"allowed_clients":[]}' \
  http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert)
test "\$unsafe_smb_status" = 400
test "\$samba_before" = "\$(digest_or_absent /etc/samba/homekhelper.d/shares.conf)"
test ! -e "\$shares/unsafe-smb-e2e"
# An invalid Samba username must be rejected before changing the generated config or share state.
install --directory --owner root --group homekhelper --mode 0750 "\$shares/\$unsafe_smb_user_id"
unsafe_smb_user_status=\$(curl -q --silent --show-error --output "\$smb_response_file" --write-out '%{http_code}' \
  --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' \
  --data '{"id":"integration-smb-unsafe-user","name":"Unsafe SMB user E2E","path":"integration-smb-unsafe-user","protocol":"smb","read_only":true,"allowed_clients":["127.0.0.1"],"allowed_users":["user;include=/etc/shadow"]}' \
  http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert)
test "\$unsafe_smb_user_status" = 400
python3 - "\$smb_response_file" <<'PY'
import json,sys
error = json.load(open(sys.argv[1], encoding='utf-8'))['error']
assert 'invalid or duplicate Samba username' in error, error
PY
test "\$samba_before" = "\$(digest_or_absent /etc/samba/homekhelper.d/shares.conf)"
unsafe_share_list=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list)
! printf '%s' "\$unsafe_share_list" | grep --fixed-strings --quiet "\$unsafe_smb_user_id"
printf '%s\\n' 'Unsafe Samba account restrictions were rejected without changing config or state.'
useradd --system --groups homekhelper --home-dir /nonexistent --shell /usr/sbin/nologin "\$smb_user"
install --directory --owner "\$smb_user" --group "\$smb_user" --mode 0700 "\$shares/\$smb_id"
install --directory --owner root --group homekhelper --mode 0750 "\$shares/\$failed_smb_id"
install --directory --owner root --group homekhelper --mode 0750 "\$shares/\$nfs_id"
smb_password=\$(openssl rand -base64 24 | tr -d '\n' | tr '/+' 'AZ')
# The password is written as the daemon account into SecretStore, then resolved only transiently
# by the share plugin. This test must not provision Samba directly with smbpasswd.
printf '%s' "\$smb_password" | runuser -u homekhelper -- /usr/bin/homectl secret put shares.samba "\$smb_secret_key" --state-path /var/lib/homekhelper/homekhelper.db >/dev/null
samba_plan_status=\$(curl -q --silent --show-error --output "\$smb_response_file" --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_user\",\"password_secret_key\":\"\$smb_secret_key\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert_samba_account)
if [ "\$samba_plan_status" != 200 ]; then
  samba_plan_response=\$(cat "\$smb_response_file")
  if [ -n "\$smb_password" ]; then
    samba_plan_response=\${samba_plan_response//"\$smb_password"/[redacted]}
  fi
  printf 'Samba account plan request returned HTTP %s; response: %.1000s\\n' \\
    "\$samba_plan_status" "\$samba_plan_response" >&2
  exit 1
fi
account_list=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list_samba_accounts)
printf '%s' "\$account_list" | grep --fixed-strings --quiet "\$smb_user"
printf '%s' "\$account_list" | grep --fixed-strings --quiet "\$smb_secret_key"
! printf '%s' "\$account_list" | grep --fixed-strings --quiet "\$smb_password"
missing_samba_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"missing-samba-e2e\",\"password_secret_key\":\"\$smb_secret_key\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert_samba_account)
test "\$missing_samba_status" = 200
missing_samba_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{"username":"missing-samba-e2e"}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/provision_samba_account)
test "\$missing_samba_status" = 400
! pdbedit -L -u missing-samba-e2e >/dev/null 2>&1
# A valid-looking allowed_users name must not be persisted or rendered until it exists in
# Samba's passdb. Check both desired state and the previous generated config remain unchanged.
install --directory --owner root --group homekhelper --mode 0750 "\$shares/\$missing_smb_user_id"
share_config_before_missing_samba_user=\$(digest_or_absent /etc/samba/homekhelper.d/shares.conf)
missing_samba_share_status=\$(curl -q --silent --output "\$smb_response_file" --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{"id":"integration-smb-missing-account","name":"Missing Samba user E2E","path":"integration-smb-missing-account","protocol":"smb","read_only":true,"allowed_clients":["127.0.0.1"],"allowed_users":["missing-samba-e2e"]}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert)
test "\$missing_samba_share_status" = 400
test "\$share_config_before_missing_samba_user" = "\$(digest_or_absent /etc/samba/homekhelper.d/shares.conf)"
missing_samba_share_list=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list)
! printf '%s' "\$missing_samba_share_list" | grep --fixed-strings --quiet "\$missing_smb_user_id"
printf '%s\n' 'An SMB share rejected a nonexistent allowed user without changing config or state.'
# A failed real helper command must not consume the retryable account plan or its password
# secret, and must not leave a Samba identity behind. Limit this executable substitution to
# the disposable guest; the EXIT trap restores the package binary even on an assertion failure.
smbpasswd_real=\$(readlink -f /usr/bin/smbpasswd)
smbpasswd_original="\$smbpasswd_real.homekhelper-e2e-original"
test -x "\$smbpasswd_real"
test ! -e "\$smbpasswd_original"
cp --preserve=mode,ownership,timestamps "\$smbpasswd_real" "\$smbpasswd_original"
printf '#!/bin/sh\nexit 1\n' > "\$smbpasswd_real"
chmod --reference="\$smbpasswd_original" "\$smbpasswd_real"
provision_failure_status=\$(curl -q --silent --output "\$smb_response_file" --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_user\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/provision_samba_account)
test "\$provision_failure_status" = 400
python3 - "\$smb_response_file" <<'PY'
import json, sys
error = json.load(open(sys.argv[1], encoding='utf-8'))['error']
assert 'privileged Samba account apply rejected' in error, error
PY
! pdbedit -L | grep --fixed-strings --quiet "\$smb_user:"
account_list=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list_samba_accounts)
printf '%s' "\$account_list" | grep --fixed-strings --quiet "\$smb_user"
printf '%s' "\$account_list" | grep --fixed-strings --quiet "\$smb_secret_key"
test -e "/var/lib/homekhelper/secrets/shares.samba/\$smb_secret_key.secret"
mv -f -- "\$smbpasswd_original" "\$smbpasswd_real"
smbpasswd_original=''
printf '%s\n' 'Failed Samba provisioning preserved the account plan and password secret for retry.'
curl -q --fail --silent --show-error --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_user\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/provision_samba_account
curl -q --fail --silent --show-error --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"id\":\"\$smb_id\",\"name\":\"Integration SMB E2E\",\"path\":\"\$smb_id\",\"protocol\":\"smb\",\"read_only\":false,\"allowed_clients\":[\"127.0.0.1\"],\"allowed_users\":[\"\$smb_user\"]}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert
testparm --suppress-prompt >/dev/null
printf '%s\n' 'SMB configuration passed.'
# Force testparm itself to fail once, then prove the share plan and generated config are rolled
# back. This executable substitution is confined to this disposable guest and is restored by the
# EXIT trap even if an assertion fails.
testparm_path=\$(PATH=/usr/sbin:/usr/bin:/sbin:/bin command -v testparm)
testparm_real=\$(readlink -f "\$testparm_path")
test -x "\$testparm_real"
testparm_original="\$testparm_real.homekhelper-e2e-original"
test ! -e "\$testparm_original"
cp --preserve=mode,ownership,timestamps "\$testparm_real" "\$testparm_original"
printf '#!/bin/sh\nif [ -e %s ]; then\n  exit 1\nfi\nexec %s "\$@"\n' \
  "\$testparm_failure_marker" "\$testparm_original" > "\$testparm_real"
chmod --reference="\$testparm_original" "\$testparm_real"
install --directory --owner root --group homekhelper --mode 0750 "\$shares/\$testparm_failure_id"
share_config_before_testparm_failure=\$(digest_or_absent /etc/samba/homekhelper.d/shares.conf)
touch "\$testparm_failure_marker"
testparm_failure_status=\$(curl -q --silent --show-error --output "\$smb_response_file" --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{"id":"integration-smb-testparm-failure","name":"Testparm failure E2E","path":"integration-smb-testparm-failure","protocol":"smb","read_only":true,"allowed_clients":["127.0.0.1"]}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert)
test "\$testparm_failure_status" = 400
python3 - "\$smb_response_file" <<'PY'
import json,sys
error = json.load(open(sys.argv[1], encoding='utf-8'))['error']
assert error.startswith('share apply failed; previous definition was restored'), error
PY
rm -f -- "\$testparm_failure_marker"
mv -f -- "\$testparm_original" "\$testparm_real"
testparm_original=''
test "\$share_config_before_testparm_failure" = "\$(digest_or_absent /etc/samba/homekhelper.d/shares.conf)"
testparm_failure_share_list=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list)
! printf '%s' "\$testparm_failure_share_list" | grep --fixed-strings --quiet "\$testparm_failure_id"
printf '%s\n' 'Samba testparm validation failure preserved the prior config and share state.'
share_config_before_failure=\$(digest_or_absent /etc/samba/homekhelper.d/shares.conf)
systemctl stop smbd
smbd_stopped=true
reload_failure_status=\$(curl -q --silent --output "\$smb_response_file" --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"id\":\"\$failed_smb_id\",\"name\":\"Failed reload E2E\",\"path\":\"\$failed_smb_id\",\"protocol\":\"smb\",\"read_only\":true,\"allowed_clients\":[\"127.0.0.1\"]}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert)
test "\$reload_failure_status" = 400
systemctl start smbd
smbd_stopped=false
test "\$share_config_before_failure" = "\$(digest_or_absent /etc/samba/homekhelper.d/shares.conf)"
share_list=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list)
! printf '%s' "\$share_list" | grep --fixed-strings --quiet "\$failed_smb_id"
printf '%s\n' 'Samba apply failure restored the prior config and share state.'
remove_while_authorized_status=\$(curl -q --silent --output /dev/null --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_user\",\"confirmation\":\"remove-samba-account:\$smb_user\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove_samba_account)
test "\$remove_while_authorized_status" = 400
pdbedit -L -u "\$smb_user" >/dev/null
chmod 0600 "\$smb_auth_file" "\$wrong_smb_auth_file"
printf 'username = %s\npassword = %s\ndomain = WORKGROUP\n' "\$smb_user" "\$smb_password" > "\$smb_auth_file"
printf 'username = %s\npassword = %s\ndomain = WORKGROUP\n' "\$smb_user" 'wrong-password' > "\$wrong_smb_auth_file"
smbclient "//127.0.0.1/Integration SMB E2E" -m SMB3 -A "\$smb_auth_file" -c 'ls' >/dev/null
if smbclient "//127.0.0.1/Integration SMB E2E" -m SMB3 -A "\$wrong_smb_auth_file" -c 'ls' >/dev/null 2>&1; then
  echo 'SMB accepted an invalid account password' >&2
  exit 1
fi
printf '%s\n' 'Rotating the Samba password through the SecretStore-backed account operation.'
smb_rotated_password=\$(openssl rand -base64 24 | tr -d '\n' | tr '/+' 'BZ')
printf '%s' "\$smb_rotated_password" | runuser -u homekhelper -- /usr/bin/homectl secret put shares.samba "\$smb_rotated_secret_key" --state-path /var/lib/homekhelper/homekhelper.db >/dev/null
rotate_samba_status=\$(curl -q --silent --show-error --output "\$smb_response_file" --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_user\",\"password_secret_key\":\"\$smb_rotated_secret_key\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/rotate_samba_account)
if [ "\$rotate_samba_status" != 200 ]; then
  cat "\$smb_response_file" >&2
  printf 'Samba password rotation returned HTTP %s.\n' "\$rotate_samba_status" >&2
  exit 1
fi
rotated_account_list=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list_samba_accounts)
printf '%s' "\$rotated_account_list" | grep --fixed-strings --quiet "\$smb_rotated_secret_key"
! printf '%s' "\$rotated_account_list" | grep --fixed-strings --quiet "\$smb_rotated_password"
test -e "/var/lib/homekhelper/secrets/shares.samba/\$smb_secret_key.secret"
test -e "/var/lib/homekhelper/secrets/shares.samba/\$smb_rotated_secret_key.secret"
printf 'username = %s\npassword = %s\ndomain = WORKGROUP\n' "\$smb_user" "\$smb_rotated_password" > "\$smb_auth_file"
printf 'username = %s\npassword = %s\ndomain = WORKGROUP\n' "\$smb_user" "\$smb_password" > "\$wrong_smb_auth_file"
if smbclient "//127.0.0.1/Integration SMB E2E" -m SMB3 -A "\$wrong_smb_auth_file" -c 'ls' >/dev/null 2>&1; then
  echo 'SMB accepted the previous password after rotation' >&2
  exit 1
fi
smbclient "//127.0.0.1/Integration SMB E2E" -m SMB3 -A "\$smb_auth_file" -c 'ls' >/dev/null
disable_samba_status=\$(curl -q --silent --show-error --output "\$smb_response_file" --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_user\",\"enabled\":false}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/set_samba_account_enabled)
test "\$disable_samba_status" = 200
if smbclient "//127.0.0.1/Integration SMB E2E" -m SMB3 -A "\$smb_auth_file" -c 'ls' >/dev/null 2>&1; then
  echo 'Disabled Samba account still authenticated over SMB' >&2
  exit 1
fi
enable_samba_status=\$(curl -q --silent --show-error --output "\$smb_response_file" --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_user\",\"enabled\":true}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/set_samba_account_enabled)
test "\$enable_samba_status" = 200
smbclient "//127.0.0.1/Integration SMB E2E" -m SMB3 -A "\$smb_auth_file" -c 'ls' >/dev/null
smb_password="\$smb_rotated_password"
printf '%s\n' 'Samba password rotation invalidated the prior password; disable and re-enable changed real SMB authentication.'
printf '%s\n' 'SMB provider passed.'
if [ "\$run_samba_browser_e2e" = 1 ]; then
  # Permit the second disposable account to read the test directory while the Python browser
  # controller verifies its login, rotation and enabled state using smbclient.
  chmod 0755 "\$shares/\$smb_id"
  command -v /usr/bin/chromium >/dev/null || {
    printf '%s\n' 'Opt-in Samba browser E2E requires Chromium already installed in the disposable guest; no packages are installed by this scenario.' >&2
    exit 1
  }
  ! id --user "\$smb_ui_user" >/dev/null 2>&1
  ! id --user "\$smb_ui_missing_user" >/dev/null 2>&1
  ! pdbedit -L -u "\$smb_ui_missing_user" >/dev/null 2>&1
  test ! -e "/var/lib/homekhelper/secrets/shares.samba/\$smb_ui_secret_key.secret"
  test ! -e "/var/lib/homekhelper/secrets/shares.samba/\$smb_ui_rotated_secret_key.secret"
  useradd --system --groups homekhelper --home-dir /nonexistent --shell /usr/sbin/nologin "\$smb_ui_user"
  smb_ui_user_created=true
  smb_ui_password=\$(openssl rand -base64 24 | tr -d '\n' | tr '/+' 'CZ')
  smb_ui_rotated_password=\$(openssl rand -base64 24 | tr -d '\n' | tr '/+' 'DY')
  printf '%s' "\$smb_ui_password" | runuser -u homekhelper -- /usr/bin/homectl secret put shares.samba "\$smb_ui_secret_key" --state-path /var/lib/homekhelper/homekhelper.db >/dev/null
  printf '%s' "\$smb_ui_rotated_password" | runuser -u homekhelper -- /usr/bin/homectl secret put shares.samba "\$smb_ui_rotated_secret_key" --state-path /var/lib/homekhelper/homekhelper.db >/dev/null
  HOMEKHELPER_UI_BASE_URL='http://127.0.0.1:9080' \
    HOMEKHELPER_UI_USERNAME='integration-admin' \
    HOMEKHELPER_UI_PASSWORD="\$admin_password" \
    HOMEKHELPER_SAMBA_UI_USERNAME="\$smb_ui_user" \
    HOMEKHELPER_SAMBA_UI_MISSING_USERNAME="\$smb_ui_missing_user" \
    HOMEKHELPER_SAMBA_UI_SECRET_KEY="\$smb_ui_secret_key" \
    HOMEKHELPER_SAMBA_UI_ROTATED_SECRET_KEY="\$smb_ui_rotated_secret_key" \
    HOMEKHELPER_SAMBA_UI_PASSWORD="\$smb_ui_password" \
    HOMEKHELPER_SAMBA_UI_ROTATED_PASSWORD="\$smb_ui_rotated_password" \
    PYTHONPATH="\$remote_browser_dir" /usr/bin/python3 "\$remote_browser_dir/samba_account_browser_e2e.py"
  ! pdbedit -L | grep --fixed-strings --quiet "\$smb_ui_user:"
  ! pdbedit -L | grep --fixed-strings --quiet "\$smb_ui_missing_user:"
  id --user "\$smb_ui_user" >/dev/null
  ! id --user "\$smb_ui_missing_user" >/dev/null 2>&1
  browser_account_list=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list_samba_accounts)
  ! printf '%s' "\$browser_account_list" | grep --fixed-strings --quiet "\$smb_ui_user"
  ! printf '%s' "\$browser_account_list" | grep --fixed-strings --quiet "\$smb_ui_missing_user"
  printf '%s\n' 'Chromium UI provisioned, rotated, disabled and re-enabled a Samba account; every state was checked using live SMB authentication. Missing identities were rejected and both plans were removed.'
fi
# Remove the primary test user from the live share only after the SMB authentication checks and
# browser account flow have completed. Account removal is correctly refused while any share
# still authorizes that user.
share_payload=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list | python3 -c 'import json,sys; shares=json.load(sys.stdin); share=next(item for item in shares if item["id"] == "integration-smb-e2e"); share["allowed_users"]=[user for user in share.get("allowed_users",[]) if user != sys.argv[1]]; print(json.dumps(share))' "\$smb_user")
deauthorize_status=\$(curl -q --silent --show-error --output "\$smb_response_file" --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "\$share_payload" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert)
test "\$deauthorize_status" = 200
# Make passdb inspection fail once in this disposable guest. Removal must fail closed and keep
# both the desired account plan and its SecretStore reference so an operator can retry.
pdbedit_real=\$(readlink -f "\$(command -v pdbedit)")
pdbedit_original="\$pdbedit_real.homekhelper-e2e-original"
test -x "\$pdbedit_real"
test ! -e "\$pdbedit_original"
cp --preserve=mode,ownership,timestamps "\$pdbedit_real" "\$pdbedit_original"
printf '#!/bin/sh\nexit 1\n' > "\$pdbedit_real"
chmod --reference="\$pdbedit_original" "\$pdbedit_real"
pdbedit_failure_status=\$(curl -q --silent --output "\$smb_response_file" --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_user\",\"confirmation\":\"remove-samba-account:\$smb_user\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove_samba_account)
test "\$pdbedit_failure_status" = 400
python3 - "\$smb_response_file" <<'PY'
import json, sys
error = json.load(open(sys.argv[1], encoding='utf-8'))['error']
assert 'privileged Samba account removal rejected' in error, error
assert 'Samba passdb listing failed' in error, error
PY
account_list=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list_samba_accounts)
printf '%s' "\$account_list" | grep --fixed-strings --quiet "\$smb_user"
test -e "/var/lib/homekhelper/secrets/shares.samba/\$smb_secret_key.secret"
mv -f -- "\$pdbedit_original" "\$pdbedit_real"
pdbedit_original=''
printf '%s\n' 'Samba account removal retained its plan and secret after passdb inspection failed.'
curl -q --fail --silent --show-error --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"username\":\"\$smb_user\",\"confirmation\":\"remove-samba-account:\$smb_user\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove_samba_account
! pdbedit -L | grep --fixed-strings --quiet "\$smb_user:"
id --user "\$smb_user" >/dev/null
account_list=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list_samba_accounts)
! printf '%s' "\$account_list" | grep --fixed-strings --quiet "\$smb_user"
printf '%s' "\$account_list" | grep --fixed-strings --quiet missing-samba-e2e
test -e "/var/lib/homekhelper/secrets/shares.samba/\$smb_secret_key.secret"
curl -q --fail --silent --show-error --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{"username":"missing-samba-e2e","confirmation":"remove-samba-account:missing-samba-e2e"}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove_samba_account
account_list=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list_samba_accounts)
! printf '%s' "\$account_list" | grep --fixed-strings --quiet missing-samba-e2e
test ! -e "/var/lib/homekhelper/secrets/shares.samba/\$smb_secret_key.cred"
test ! -e "/var/lib/homekhelper/secrets/shares.samba/\$smb_secret_key.secret"
printf '%s\n' 'Samba account removal preserved the Unix user and retained shared credentials until the final reference was removed.'
if [ "\$run_samba_browser_e2e" = 1 ]; then
  chmod 0700 "\$shares/\$smb_id"
fi
curl -q --fail --silent --show-error --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"id\":\"\$smb_id\"}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/remove
# Force a real one-shot `exportfs -ra` failure inside this disposable guest. The helper must
# restore the generated exports file, reload the old state successfully, and the API must restore
# its desired-state record. The EXIT trap restores the packaged executable even if an assertion
# below fails.
install --directory --owner root --group homekhelper --mode 0750 "\$shares/\$nfs_failed_id"
exports_before_nfs_failure=\$(digest_or_absent "\$exports_file")
exportfs_path=\$(PATH=/usr/sbin:/usr/bin:/sbin:/bin command -v exportfs)
exportfs_real=\$(readlink -f "\$exportfs_path")
test -x "\$exportfs_real"
exportfs_original="\$exportfs_real.homekhelper-e2e-original"
test ! -e "\$exportfs_original"
cp --preserve=mode,ownership,timestamps "\$exportfs_real" "\$exportfs_original"
printf '#!/bin/sh\\nif [ -e %s ]; then\\n  rm -f -- %s\\n  exit 1\\nfi\\nexec %s "\$@"\\n' \\
  "\$nfs_reload_marker" "\$nfs_reload_marker" "\$exportfs_original" > "\$exportfs_real"
chmod --reference="\$exportfs_original" "\$exportfs_real"
touch "\$nfs_reload_marker"
nfs_reload_failure_status=\$(curl -q --silent --show-error --output "\$smb_response_file" --write-out '%{http_code}' --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"id\":\"\$nfs_failed_id\",\"name\":\"NFS reload failure E2E\",\"path\":\"\$nfs_failed_id\",\"protocol\":\"nfs\",\"read_only\":true,\"allowed_clients\":[\"127.0.0.1\"]}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert)
test "\$nfs_reload_failure_status" = 400
python3 - "\$smb_response_file" <<'PY'
import json, sys
error = json.load(open(sys.argv[1], encoding='utf-8'))['error']
assert error.startswith('share apply failed; previous definition was restored'), error
PY
mv -f -- "\$exportfs_original" "\$exportfs_real"
exportfs_original=''
test "\$exports_before_nfs_failure" = "\$(digest_or_absent "\$exports_file")"
if exportfs -v | grep --fixed-strings --quiet "\$shares/\$nfs_failed_id"; then
  echo 'Failed NFS export remained active after rollback.' >&2
  exit 1
fi
nfs_failure_share_list=\$(curl -q --fail --silent --show-error --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data '{}' http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/list)
! printf '%s' "\$nfs_failure_share_list" | grep --fixed-strings --quiet "\$nfs_failed_id"
printf '%s\\n' 'NFS exportfs failure restored the previous exports file and share state.'
unset admin_password
curl -q --fail --silent --show-error --output /dev/null --cookie "\$jar" --header "x-csrf-token: \$csrf" --header 'content-type: application/json' --data "{\"id\":\"\$nfs_id\",\"name\":\"Integration NFS E2E\",\"path\":\"\$nfs_id\",\"protocol\":\"nfs\",\"read_only\":true,\"allowed_clients\":[\"127.0.0.1\"]}" http://127.0.0.1:9080/api/v1/plugins/shares.core/operations/upsert
exportfs -v | grep --fixed-strings --quiet "\$shares/\$nfs_id"
printf '%s\n' 'NFS export passed.'
install --directory --mode 0700 "\$nfs_mount"
mount -t nfs -o vers=3,ro 127.0.0.1:"\$shares/\$nfs_id" "\$nfs_mount"
findmnt --noheadings --output FSTYPE --target "\$nfs_mount" | grep --fixed-strings --quiet nfs
REMOTE
printf '%s\n' 'SMB/NFS VM integration test passed.'
