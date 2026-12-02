#!/usr/bin/env bash
# Exercise the verified candidate's Traefik adapter in a loopback-only Debian QCOW2 guest.
# This runner never creates a VM, edits host network state, or touches a host disk.
set -euo pipefail
umask 077

: "${HOMEKHELPER_RUN_TRAEFIK_VM_E2E:?set to 1 to run the Traefik guest test}"
[[ $HOMEKHELPER_RUN_TRAEFIK_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_TRAEFIK_VM_E2E must be 1' >&2
    exit 2
}
: "${HOMEKHELPER_VM_ROOT:?set the root of the disposable Debian QCOW2 guest}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the disposable VM administrator password}"
: "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set the verified candidate already installed in the guest}"

readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly vm_root=$(cd -- "$HOMEKHELPER_VM_ROOT" && pwd -P)
readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-$vm_root/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@$ssh_host}"
readonly known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-$vm_root/known_hosts}"
readonly remote_root="/var/tmp/homekhelper-traefik-e2e-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"

fail() { printf 'Traefik VM E2E: %s\n' "$1" >&2; exit 1; }
cpu2() { nice -n 19 taskset -c 2 "$@"; }
ssh_vm() {
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
}

[[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] \
    || fail 'SSH is permitted only through the loopback VM forward'
[[ -r $ssh_key && -r $known_hosts ]] || fail 'the selected disposable VM credentials are missing'
compgen -G "$vm_root/*.qcow2" >/dev/null || fail 'VM root must contain its Debian QCOW2 guest'
[[ -d $candidate_directory && ! -L $candidate_directory ]] \
    || fail 'verified candidate directory must be a real directory'

cpu2 "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
candidate_commit=$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")
[[ -n $candidate_commit && $candidate_commit == "$(git -C "$project_root" rev-parse HEAD)" ]] \
    || fail 'candidate commit differs from this checkout'
expected_daemon=$(awk '$2 == "target/debug/homekhelperd" {print $1}' \
    "$candidate_directory/artifacts.sha256")
expected_helper=$(awk '$2 == "target/debug/homekhelper-privileged" {print $1}' \
    "$candidate_directory/artifacts.sha256")
[[ $expected_daemon =~ ^[0-9a-f]{64}$ && $expected_helper =~ ^[0-9a-f]{64}$ ]] \
    || fail 'candidate inventory omits the daemon or privileged helper'
ssh_vm 'virt=$(systemd-detect-virt --vm); case "$virt" in qemu|kvm) ;; *) exit 1 ;; esac; . /etc/os-release; test "$ID" = debian && test "$VERSION_ID" = 13; test -f /usr/lib/homekhelper/installed-artifacts.sha256'
for binary in homekhelperd homekhelper-privileged; do
    if [[ $binary == homekhelperd ]]; then expected=$expected_daemon; else expected=$expected_helper; fi
    ssh_vm "awk '\$2 == \"usr/bin/$binary\" {print \$1}' /usr/lib/homekhelper/installed-artifacts.sha256 | grep --fixed-strings --line-regexp --quiet '$expected'"
done

remote_script=$(mktemp "${TMPDIR:-/tmp}/homekhelper-traefik-e2e.XXXXXXXX")
chmod 0600 "$remote_script"
trap 'rm -f -- "$remote_script"' EXIT
cat > "$remote_script" <<'REMOTE'
set -euo pipefail
umask 077
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?administrator password was not received}"
readonly remote_root='REMOTE_ROOT'
readonly route_id='hkh-traefik-e2e'
readonly original_host='hkh-traefik-vm.example.test'
readonly edited_host='hkh-traefik-edited-vm.example.test'
readonly rejected_host='hkh-traefik-rollback-vm.example.test'
readonly static_file=/etc/traefik/traefik.yml
readonly dynamic_file=/etc/traefik/dynamic/homekhelper.yml
readonly daemon_override=/etc/systemd/system/homekhelperd.service.d/traefik-e2e.conf
mkdir -m 0700 -- "$remote_root"
mkdir -m 0700 -- "$remote_root/original"
installed_traefik=false
was_active=false
static_existed=false
dynamic_existed=false
daemon_override_existed=false
if dpkg-query --show --showformat='${db:Status-Status}' traefik 2>/dev/null | grep --quiet '^installed$'; then installed_traefik=true; fi
if systemctl is-active --quiet traefik.service 2>/dev/null; then was_active=true; fi
if [[ -e $static_file ]]; then static_existed=true; cp -a -- "$static_file" "$remote_root/original/traefik.yml"; fi
if [[ -e $dynamic_file ]]; then dynamic_existed=true; cp -a -- "$dynamic_file" "$remote_root/original/homekhelper.yml"; fi
if [[ -e $daemon_override ]]; then daemon_override_existed=true; cp -a -- "$daemon_override" "$remote_root/original/daemon-traefik-e2e.conf"; fi

jar="$remote_root/cookies"
csrf=''
api_post() {
  curl --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "$2" \
    "http://127.0.0.1:9080/api/v1/plugins/$1"
}
remove_test_route() {
  [[ -n $csrf ]] || return 0
  api_post 'vpn.reverse-proxy/operations/remove' "{\"id\":\"$route_id\"}" >/dev/null 2>&1 || true
  api_post 'vpn.reverse-proxy.traefik/operations/apply' '{}' >/dev/null 2>&1 || true
}
cleanup() {
  local status=$?
  remove_test_route
  systemctl stop traefik.service >/dev/null 2>&1 || true
  rm -f -- "$daemon_override"
  if [[ $static_existed == true ]]; then cp -a -- "$remote_root/original/traefik.yml" "$static_file"; else rm -f -- "$static_file"; fi
  if [[ $dynamic_existed == true ]]; then
    install -d -m 0755 "$(dirname -- "$dynamic_file")"
    cp -a -- "$remote_root/original/homekhelper.yml" "$dynamic_file"
  else
    rm -f -- "$dynamic_file"
  fi
  if [[ $daemon_override_existed == true ]]; then cp -a -- "$remote_root/original/daemon-traefik-e2e.conf" "$daemon_override"; fi
  systemctl daemon-reload || true
  systemctl restart homekhelperd.service >/dev/null 2>&1 || true
  if [[ $was_active == true ]]; then systemctl restart traefik.service >/dev/null 2>&1 || true; else systemctl stop traefik.service >/dev/null 2>&1 || true; fi
  if [[ $installed_traefik == false ]]; then apt-get purge --yes --quiet traefik >/dev/null 2>&1 || true; fi
  rm -rf -- "$remote_root"
  exit "$status"
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet traefik curl
command -v traefik >/dev/null
install -d -m 0755 /etc/traefik/dynamic /etc/systemd/system/homekhelperd.service.d
cat > "$static_file" <<EOF
entryPoints:
  websecure:
    address: "127.0.0.1:18443"
providers:
  file:
    filename: "$dynamic_file"
    watch: true
log:
  level: INFO
EOF
chmod 0644 "$static_file"
cat > "$dynamic_file" <<'EOF'
# HomeKhelper-managed test baseline.
http:
  routers: {}
  services: {}
EOF
chmod 0644 "$dynamic_file"
printf '[Service]\nEnvironment=HOMEKHELPER_TRAEFIK_RUNTIME=true\n' > "$daemon_override"
chmod 0644 "$daemon_override"
systemctl daemon-reload
systemctl restart traefik.service
systemctl restart homekhelperd.service
for attempt in {1..30}; do
  if curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null; then break; fi
  [[ $attempt != 30 ]] || { echo 'HomeKhelper did not become healthy with Traefik enabled' >&2; exit 1; }
  sleep 1
done
systemctl is-active --quiet traefik.service
systemctl is-active --quiet homekhelper-privileged.service
test -S /run/homekhelper/privileged.sock
login=$(curl --fail --silent --show-error --cookie-jar "$jar" \
  --header 'content-type: application/json' \
  --data "$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | python3 -c 'import json,sys; print(json.dumps({"username":"integration-admin","password":sys.stdin.read()}))')" \
  http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
test -n "$csrf"
plugins=$(curl --fail --silent --show-error --cookie "$jar" http://127.0.0.1:9080/api/v1/plugins)
printf '%s' "$plugins" | grep --quiet 'vpn.reverse-proxy.traefik'

upsert_route() {
  local payload
  payload=$(python3 -c 'import json,sys; print(json.dumps({"id":"hkh-traefik-e2e","app_id":"test-app","hostname":sys.argv[1],"bind_address":"127.0.0.1","upstream_port":9080,"mode":"vpn_only"}))' "$1")
  api_post 'vpn.reverse-proxy/operations/upsert' "$payload" >/dev/null
}
apply_provider() { api_post 'vpn.reverse-proxy.traefik/operations/apply' '{}' >/dev/null; }
probe_route() {
  curl --silent --show-error --fail --insecure \
    --resolve "$1:18443:127.0.0.1" "https://$1:18443/api/v1/health" >/dev/null
}

upsert_route "$original_host"
apply_provider
grep --fixed-strings --quiet "$original_host" "$dynamic_file"
grep --fixed-strings --quiet 'tls: {}' "$dynamic_file"
test "$(stat --format=%a "$dynamic_file")" = 644
systemctl is-active --quiet traefik.service
probe_route "$original_host"

upsert_route "$edited_host"
apply_provider
grep --fixed-strings --quiet "$edited_host" "$dynamic_file"
! grep --fixed-strings --quiet "$original_host" "$dynamic_file"
probe_route "$edited_host"

# Stop only the guest proxy to force the helper reload to fail after its validated candidate
# document has been written. It must restore the exact previous dynamic file.
before_rollback=$(sha256sum -- "$dynamic_file" | cut -d' ' -f1)
systemctl stop traefik.service
upsert_route "$rejected_host"
apply_status=0
api_post 'vpn.reverse-proxy.traefik/operations/apply' '{}' >/dev/null 2>&1 || apply_status=$?
[[ $apply_status != 0 ]] || { echo 'Traefik apply unexpectedly succeeded while its service was stopped' >&2; exit 1; }
after_rollback=$(sha256sum -- "$dynamic_file" | cut -d' ' -f1)
[[ $after_rollback == "$before_rollback" ]] || { echo 'helper failed to restore the previous dynamic file' >&2; exit 1; }
grep --fixed-strings --quiet "$edited_host" "$dynamic_file"
! grep --fixed-strings --quiet "$rejected_host" "$dynamic_file"
systemctl start traefik.service
for attempt in {1..30}; do
  if probe_route "$edited_host"; then break; fi
  [[ $attempt != 30 ]] || { echo 'the previous route did not recover after rollback' >&2; exit 1; }
  sleep 1
done

remove_test_route
csrf=''
printf '%s\n' 'Traefik guest apply, live routing, edit, and helper rollback passed.'
REMOTE

python3 - "$remote_script" "$remote_root" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
path.write_text(path.read_text().replace("REMOTE_ROOT", sys.argv[2]))
PY

printf '%s\0' "$HOMEKHELPER_VM_ADMIN_PASSWORD" |
    cat - "$remote_script" |
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        'IFS= read -r -d "" HOMEKHELPER_VM_ADMIN_PASSWORD; export HOMEKHELPER_VM_ADMIN_PASSWORD; exec bash -s'

cpu2 "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
printf 'Traefik provider E2E passed on verified candidate %s.\n' "$candidate_commit"
