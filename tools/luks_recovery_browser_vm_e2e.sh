#!/usr/bin/env bash
# Run the LUKS recovery-key browser E2E inside one explicitly selected disposable Debian guest.
set -Eeuo pipefail

: "${HOMEKHELPER_VM_ROOT:?set HOMEKHELPER_VM_ROOT to the disposable VM directory}"
: "${HOMEKHELPER_EXPECTED_DAEMON_SHA256:?set the verified candidate daemon SHA-256}"

[[ $HOMEKHELPER_EXPECTED_DAEMON_SHA256 =~ ^[[:xdigit:]]{64}$ ]] || {
  printf '%s\n' 'HOMEKHELPER_EXPECTED_DAEMON_SHA256 must be a 64-character SHA-256 digest.' >&2
  exit 2
}
[[ -d $HOMEKHELPER_VM_ROOT ]] || {
  printf '%s\n' 'HOMEKHELPER_VM_ROOT must name an existing disposable VM directory.' >&2
  exit 2
}

vm_root=$(cd -- "$HOMEKHELPER_VM_ROOT" && pwd -P)
readonly vm_root
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-$vm_root/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-$vm_root/known_hosts}"
readonly password_file="${HOMEKHELPER_UI_PASSWORD_FILE:-$vm_root/.integration-admin-password}"
readonly source_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly remote_dir="/var/tmp/homekhelper-luks-browser-e2e-$(id -u)-$$"
readonly ownership_token="$(date +%s)-$(id -u)-$$-$RANDOM"

[[ $ssh_port =~ ^[0-9]+$ ]] && (( ssh_port > 0 && ssh_port <= 65535 )) || {
  printf '%s\n' 'HOMEKHELPER_VM_SSH_PORT must be a valid TCP port.' >&2
  exit 2
}
[[ -r $ssh_key && -f $ssh_key && ! -L $ssh_key ]] || {
  printf '%s\n' 'the disposable VM SSH key is missing or is not a regular file.' >&2
  exit 1
}
[[ -r $known_hosts && -f $known_hosts && ! -L $known_hosts ]] || {
  printf '%s\n' 'the pinned disposable VM known_hosts file is missing.' >&2
  exit 1
}
[[ -r $password_file && -f $password_file && ! -L $password_file && -O $password_file ]] || {
  printf '%s\n' 'the integration password file must be a readable regular file owned by this user.' >&2
  exit 1
}
password_mode=$(stat -c '%a' -- "$password_file")
[[ $password_mode == 600 || $password_mode == 400 ]] || {
  printf '%s\n' 'the integration password file must have mode 0600 or 0400.' >&2
  exit 1
}

readonly ssh_args=(
  -F /dev/null
  -o BatchMode=yes
  -o ConnectTimeout=5
  -o StrictHostKeyChecking=yes
  -o "UserKnownHostsFile=$known_hosts"
  -i "$ssh_key"
)
readonly ssh_target='root@127.0.0.1'
temporary_remote_dir=false

cleanup() {
  local exit_code=$?
  if [[ $temporary_remote_dir == true ]]; then
    if ! ssh "${ssh_args[@]}" -p "$ssh_port" "$ssh_target" \
      "if [ -d '$remote_dir' ] && [ -f '$remote_dir/.owner' ] && [ \"\$(cat -- '$remote_dir/.owner')\" = '$ownership_token' ]; then rm -rf -- '$remote_dir'; fi"; then
      printf 'Warning: could not remove temporary LUKS browser files from guest path %s.\n' \
        "$remote_dir" >&2
      (( exit_code == 0 )) && exit_code=1
    fi
  fi
  exit "$exit_code"
}
trap cleanup EXIT

# Arm cleanup first. The ownership marker prevents a collision from deleting a pre-existing path
# if the guest rejects mkdir because this supposedly unique name is already present.
temporary_remote_dir=true
ssh "${ssh_args[@]}" -p "$ssh_port" "$ssh_target" \
  "mkdir --mode 0700 -- '$remote_dir' && printf '%s\\n' '$ownership_token' > '$remote_dir/.owner' && chmod 0600 '$remote_dir/.owner' && mkdir --mode 0700 -- '$remote_dir/tools'"
scp "${ssh_args[@]}" -P "$ssh_port" \
  "$source_root/tools/luks_recovery_browser_vm_e2e.py" \
  "$source_root/tools/ui_browser_vm_e2e.py" \
  "$ssh_target:$remote_dir/tools/"
scp "${ssh_args[@]}" -P "$ssh_port" "$password_file" \
  "$ssh_target:$remote_dir/admin-password"

# The password is read only inside the guest's root-only temporary directory. It never appears in
# this host's command arguments, output, or the remote shell command itself.
ssh "${ssh_args[@]}" -p "$ssh_port" "$ssh_target" 'bash -s' <<REMOTE
set -Eeuo pipefail
remote_dir='$remote_dir'
expected_daemon_sha256='$HOMEKHELPER_EXPECTED_DAEMON_SHA256'
guest_os=\$(systemd-detect-virt --vm)
test "\$guest_os" = qemu || test "\$guest_os" = kvm
. /etc/os-release
test "\$ID" = debian && test "\$VERSION_ID" = 13
test -d "\$remote_dir/tools"
chmod 0600 "\$remote_dir/tools/"*.py "\$remote_dir/admin-password"
cd "\$remote_dir/tools"
export HOMEKHELPER_EXPECTED_DAEMON_SHA256="\$expected_daemon_sha256"
export HOMEKHELPER_UI_USERNAME=integration-admin
IFS= read -r HOMEKHELPER_UI_PASSWORD < "\$remote_dir/admin-password" ||
  test -n "\$HOMEKHELPER_UI_PASSWORD"
export HOMEKHELPER_UI_PASSWORD
python3 luks_recovery_browser_vm_e2e.py
REMOTE
