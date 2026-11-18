#!/usr/bin/env bash
# Exercise HomeKhelper's opt-in external HTTPS host-firewall helper only in a disposable
# Debian guest. No host firewall, route, public DNS record, or router setting is touched.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly offline_mode="${HOMEKHELPER_VM_OFFLINE:-1}"
readonly allow_external_network="${HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK:-0}"
readonly reuse_build_artifacts="${HOMEKHELPER_VM_REUSE_BUILD_ARTIFACTS:-0}"
readonly build_target_directory="${CARGO_TARGET_DIR:-target}"
readonly guest_binary="/tmp/homekhelper-privileged-external-firewall-e2e-$$"

[[ $reuse_build_artifacts == 0 || $reuse_build_artifacts == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_REUSE_BUILD_ARTIFACTS must be 0 or 1' >&2
    exit 2
}
[[ $offline_mode == 0 || $offline_mode == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_OFFLINE must be 0 or 1' >&2
    exit 2
}
[[ $allow_external_network == 0 || $allow_external_network == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK must be 0 or 1' >&2
    exit 2
}
if [[ $offline_mode == 0 && $allow_external_network != 1 ]]; then
    printf '%s\n' 'External guest access requires HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=1.' >&2
    exit 2
fi
if [[ $offline_mode == 0 ]]; then
    printf '%s\n' \
        'WARNING: the guest firewall fixture may contact configured Debian mirrors to install iptables.' >&2
fi

for path in "$ssh_key" "$ssh_known_hosts"; do
    [[ -r $path ]] || { printf 'disposable Debian guest credential missing: %s\n' "$path" >&2; exit 2; }
done
ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" root@127.0.0.1 true
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" root@127.0.0.1 \
    "test ! -e '$guest_binary' && test ! -L '$guest_binary'"

if [[ $reuse_build_artifacts == 1 ]]; then
    [[ -x $build_target_directory/debug/homekhelper-privileged ]] || {
        printf 'requested prebuilt artifact is missing: %s/debug/homekhelper-privileged\n' \
            "$build_target_directory" >&2
        exit 1
    }
else
    nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 \
        cargo build --locked --offline -p homekhelper-privileged
fi
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$build_target_directory/debug/homekhelper-privileged" "root@127.0.0.1:$guest_binary"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" root@127.0.0.1 \
    "bash -s -- '$guest_binary' '$offline_mode'" <<'REMOTE'
set -euo pipefail
readonly helper="$1"
readonly offline_mode="$2"
readonly exposure_id="edge-e2e-$$"
applied=0

request() {
  /usr/bin/python3 -c 'import json,sys; print(json.dumps({"apply_external_firewall":{"bindings":json.loads(sys.argv[1])}}))' "$1"
}

managed_bindings() {
  { /usr/sbin/iptables-save -t filter; /usr/sbin/ip6tables-save -t filter; } | /usr/bin/python3 -c '
import ipaddress,json,sys
prefix="homekhelper-managed-exposure:"
bindings=[]
for line in sys.stdin:
    if prefix not in line:
        continue
    fields=line.split()
    expected=(len(fields)==20 and fields[0:3]==["-A","INPUT","-d"]
        and fields[4:9]==["-p","tcp","-m","tcp","--dport"]
        and fields[10:13]==["-m","comment","--comment"]
        and fields[14:19]==["-m","conntrack","--ctstate","NEW,ESTABLISHED","-j"]
        and fields[19]=="ACCEPT")
    marker=fields[13] if len(fields)>13 else ""
    quote=chr(34)
    if marker.startswith(quote) and marker.endswith(quote):
        marker=marker[1:-1]
    if not expected or not marker.startswith(prefix) or quote in marker or "\\" in marker:
        raise SystemExit("unexpected HomeKhelper firewall rule shape; refusing to modify rules")
    address_text=fields[3]
    if "/" in address_text:
        address_text,prefix_length=address_text.rsplit("/",1)
        expected_prefix="32" if ":" not in address_text else "128"
        if prefix_length != expected_prefix:
            raise SystemExit("managed firewall destination is broader than one host address")
    address=ipaddress.ip_address(address_text).compressed
    bindings.append({"exposure_id":marker[len(prefix):],"address":address,"port":int(fields[9])})
print(json.dumps(bindings))
'
}

bindings_with_test_rule() {
  /usr/bin/python3 -c 'import json,sys; bindings=[b for b in json.loads(sys.argv[1]) if b["exposure_id"] != sys.argv[2]]; bindings.append({"exposure_id":sys.argv[2],"address":sys.argv[3],"port":443}); print(json.dumps(bindings))' \
    "$(managed_bindings)" "$exposure_id" "$1"
}

apply_bindings() {
  request "$1" | "$helper" apply
}

cleanup() {
  if [[ $applied == 1 ]]; then
    local current remaining
    if current=$(managed_bindings) \
      && remaining=$(/usr/bin/python3 -c 'import json,sys; print(json.dumps([b for b in json.loads(sys.argv[1]) if b["exposure_id"] != sys.argv[2]]))' "$current" "$exposure_id") \
      && request "$remaining" | "$helper" apply >/dev/null; then
      applied=0
    else
      echo 'could not safely remove the test firewall rule; guest cleanup requires inspection' >&2
    fi
  fi
  rm -f -- "$helper"
}
trap cleanup EXIT
chmod 0755 "$helper"

if [[ $offline_mode == 1 ]]; then
    for command in iptables iptables-save ip6tables-save; do
        command -v "$command" >/dev/null || {
            printf 'offline firewall E2E requires preinstalled executable: %s\n' "$command" >&2
            exit 2
        }
    done
else
    apt-get update --quiet
    apt-get install --yes --quiet iptables
fi

# The gate installs only the privileged helper binary, not the full HomeKhelper package. Mirror
# just the installer's low-privilege account and root-owned state directory so the ownership
# assertion below tests the same boundary as the installed service.
if ! getent group homekhelper >/dev/null; then
  groupadd --system homekhelper
fi
if ! getent passwd homekhelper >/dev/null; then
  useradd --system --gid homekhelper --home-dir /var/lib/homekhelper \
    --no-create-home --shell /usr/sbin/nologin homekhelper
fi
if [[ ! -e /var/lib/homekhelper-privileged && ! -L /var/lib/homekhelper-privileged ]]; then
  install --directory --owner root --group root --mode 0700 /var/lib/homekhelper-privileged
fi

# Privileged desired state must remain outside the daemon's writable StateDirectory.
test "$(stat -c '%u:%a' /var/lib/homekhelper-privileged)" = '0:700'
if runuser -u homekhelper -- test -w /var/lib/homekhelper-privileged; then
  echo 'daemon account can write privileged helper state' >&2
  exit 1
fi

# Keep any pre-existing HomeKhelper rules in every complete-set update and remove only this
# test's unique exposure ID during cleanup.
first=$(bindings_with_test_rule '192.168.250.10')
second=$(bindings_with_test_rule '192.168.250.11')
applied=1
apply_bindings "$first"
test "$(stat -c '%u:%a' /var/lib/homekhelper-privileged/external-firewall.json)" = '0:600'
/usr/bin/python3 -c 'import json,sys; data=json.load(open(sys.argv[1])); assert data == json.loads(sys.argv[2])' \
  /var/lib/homekhelper-privileged/external-firewall.json "$first"
/usr/sbin/iptables-save -t filter | grep --fixed-strings "homekhelper-managed-exposure:$exposure_id" | grep --fixed-strings '192.168.250.10' >/dev/null

# Applying a replacement removes only the old managed exception and installs the new one.
apply_bindings "$second"
/usr/sbin/iptables-save -t filter | grep --fixed-strings "homekhelper-managed-exposure:$exposure_id" | grep --fixed-strings '192.168.250.11' >/dev/null
if /usr/sbin/iptables-save -t filter | grep --fixed-strings "homekhelper-managed-exposure:$exposure_id" | grep --fixed-strings '192.168.250.10' >/dev/null; then
  echo 'replacement left the previous managed firewall binding installed' >&2
  exit 1
fi

# A rejected unsafe update leaves the previous live rule intact.
unsafe=$(bindings_with_test_rule '8.8.8.8')
if apply_bindings "$unsafe"; then
  echo 'helper unexpectedly accepted a public-address host firewall binding' >&2
  exit 1
fi
/usr/sbin/iptables-save -t filter | grep --fixed-strings "homekhelper-managed-exposure:$exposure_id" | grep --fixed-strings '192.168.250.11' >/dev/null

# Roll back this exposure ID while preserving every other managed binding.
remaining=$(/usr/bin/python3 -c 'import json,sys; print(json.dumps([b for b in json.loads(sys.argv[1]) if b["exposure_id"] != sys.argv[2]]))' "$(managed_bindings)" "$exposure_id")
apply_bindings "$remaining"
applied=0
if /usr/sbin/iptables-save -t filter | grep --fixed-strings "homekhelper-managed-exposure:$exposure_id" >/dev/null; then
  echo 'rollback left a managed firewall rule installed' >&2
  exit 1
fi
REMOTE

printf '%s\n' 'External firewall helper VM integration test passed.'
