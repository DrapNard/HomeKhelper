#!/usr/bin/env bash
# Exercise the fixed OpenVSCode helper profile inside the disposable Linux VM.
set -euo pipefail

runtime="${HOMEKHELPER_OPENVSCODE_E2E_RUNTIME:-docker}"
readonly offline_mode="${HOMEKHELPER_VM_OFFLINE:-1}"
readonly allow_external_network="${HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK:-0}"
case "$runtime" in
  docker|podman) ;;
  *) printf '%s\n' 'HOMEKHELPER_OPENVSCODE_E2E_RUNTIME must be docker or podman.' >&2; exit 2 ;;
esac
[[ $offline_mode == 0 || $offline_mode == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_VM_OFFLINE must be 0 or 1.' >&2
  exit 2
}
[[ $allow_external_network == 0 || $allow_external_network == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK must be 0 or 1.' >&2
  exit 2
}
if [[ $offline_mode == 0 && $allow_external_network != 1 ]]; then
  printf '%s\n' 'External guest access requires HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=1.' >&2
  exit 2
fi
if [[ $offline_mode == 0 ]]; then
  printf '%s\n' \
    'WARNING: external guest networking is enabled; building this fixture may pull its base image from Docker Hub.' >&2
else
  "$runtime" image inspect docker.io/library/nginx:1.27.2-alpine >/dev/null 2>&1 || {
    printf '%s\n' 'Offline OpenVSCode runtime E2E requires the nginx base image preloaded.' >&2
    exit 2
  }
fi

readonly registry_root="$(mktemp -d /tmp/homekhelper-openvscode-registry.XXXXXX)"
readonly registry_config="$registry_root/config.yml"
readonly build_context="$registry_root/context"
readonly podman_registry_policy='/etc/containers/registries.conf.d/homekhelper-openvscode-e2e.conf'
readonly workspace_root='/var/lib/homekhelper/files/openvscode'
readonly socket='/run/homekhelper/privileged.sock'
readonly session_id="$(python3 -c 'import uuid; print(uuid.uuid4())')"
readonly container_name="hk-openvscode-$session_id"
readonly network_name="hk-openvscode-net-$session_id"
readonly image_tag='localhost:5000/homekhelper/openvscode-runtime-e2e:1'
registry_pid=''
workspace_created=false
workspace_root_created=false
policy_created=false
image_digest=''

cleanup() {
  local status=$?
  if [[ $status -ne 0 ]] && "$runtime" inspect "$container_name" >/dev/null 2>&1; then
    printf '\nOpenVSCode E2E diagnostic for %s (%s):\n' "$container_name" "$runtime" >&2
    printf 'State:\n' >&2
    timeout --signal=KILL 5s "$runtime" inspect --format '{{json .State}}' \
      "$container_name" 2>&1 | head -c 4096 >&2 || true
    printf '\nNetwork and published port:\n' >&2
    timeout --signal=KILL 5s "$runtime" inspect --format '{{json .NetworkSettings.Ports}} {{json .NetworkSettings.Networks}}' \
      "$container_name" 2>&1 | head -c 4096 >&2 || true
    printf '\nContainer workspace and local HTTP:\n' >&2
    timeout --signal=KILL 5s "$runtime" exec "$container_name" /bin/sh -c \
      'id; ls -ld /workspace; ls -la /workspace; wget -S -O - http://127.0.0.1:3000/marker.txt' \
      2>&1 | head -c 4096 >&2 || true
    printf '\nGuest listeners on editor port range:\n' >&2
    ss -Hltn >&2 || true
    printf '\nRecent container logs (up to 4 KiB):\n' >&2
    timeout --signal=KILL 5s "$runtime" logs --timestamps --tail 40 \
      "$container_name" 2>&1 | head -c 4096 >&2 || true
    printf '\nEnd OpenVSCode E2E diagnostic.\n' >&2
  fi
  if [[ -n $registry_pid ]]; then kill "$registry_pid" 2>/dev/null || true; fi
  "$runtime" rm --force "$container_name" >/dev/null 2>&1 || true
  "$runtime" network rm "$network_name" >/dev/null 2>&1 || true
  if [[ -n $image_digest ]]; then "$runtime" image rm "$image_digest" >/dev/null 2>&1 || true; fi
  "$runtime" image rm "$image_tag" >/dev/null 2>&1 || true
  if [[ $policy_created == true ]]; then rm -f -- "$podman_registry_policy"; fi
  if [[ $workspace_created == true ]]; then rm -rf -- "$workspace_root/$session_id"; fi
  if [[ $workspace_root_created == true ]]; then rmdir -- "$workspace_root" 2>/dev/null || true; fi
  case "$registry_root" in
    /tmp/homekhelper-openvscode-registry.*) rm -rf -- "$registry_root" ;;
    *) printf '%s\n' 'Refusing to remove unexpected OpenVSCode test registry path.' >&2 ;;
  esac
  exit "$status"
}
trap cleanup EXIT

if [[ ! -S $socket ]]; then
  printf '%s\n' 'The privileged helper socket is unavailable in the guest.' >&2
  exit 1
fi
if [[ -e $workspace_root ]]; then
  printf '%s\n' 'Refusing to replace an existing managed OpenVSCode workspace root.' >&2
  exit 1
fi
for port in 5000; do
  if ss -Hltn "sport = :$port" | grep --quiet .; then
    printf 'Refusing to use occupied guest TCP port %s for the OpenVSCode E2E.\n' "$port" >&2
    exit 1
  fi
done

daemon_uid=$(id -u homekhelper)
daemon_gid=$(id -g homekhelper)
install --directory --owner "$daemon_uid" --group "$daemon_gid" --mode 0700 "$workspace_root"
workspace_root_created=true
install --directory --owner "$daemon_uid" --group "$daemon_gid" --mode 0700 \
  "$workspace_root/$session_id" "$workspace_root/$session_id/workspace"
printf '%s\n' 'OpenVSCode runtime fixture' > "$workspace_root/$session_id/workspace/marker.txt"
chown "$daemon_uid:$daemon_gid" "$workspace_root/$session_id/workspace/marker.txt"
workspace_created=true
chmod 0600 "$workspace_root/$session_id/workspace/marker.txt"

cat > "$registry_config" <<REGISTRY
version: 0.1
log:
  level: error
  fields:
    service: homekhelper-openvscode-e2e
storage:
  filesystem:
    rootdirectory: $registry_root/data
http:
  addr: 127.0.0.1:5000
REGISTRY
install --directory --mode 0700 "$registry_root/data" "$build_context"
nohup /usr/bin/docker-registry serve "$registry_config" \
  > "$registry_root/registry.log" 2>&1 < /dev/null &
registry_pid=$!
if [[ $runtime == podman ]]; then
  if [[ -e $podman_registry_policy ]]; then
    printf '%s\n' 'Refusing to overwrite an existing Podman registry policy.' >&2
    exit 1
  fi
  install --directory --mode 0755 "$(dirname "$podman_registry_policy")"
  cat > "$podman_registry_policy" <<'REGISTRIES'
[[registry]]
location = "localhost:5000"
insecure = true
REGISTRIES
  policy_created=true
fi
for attempt in $(seq 1 20); do
  curl --fail --silent http://127.0.0.1:5000/v2/ >/dev/null && break
  sleep 1
done
curl --fail --silent http://127.0.0.1:5000/v2/ >/dev/null

cat > "$build_context/Dockerfile" <<'DOCKERFILE'
FROM docker.io/library/nginx:1.27.2-alpine
COPY nginx.conf /etc/nginx/homekhelper.conf
EXPOSE 3000
ENTRYPOINT ["/usr/sbin/nginx"]
CMD ["-g", "daemon off;", "-c", "/etc/nginx/homekhelper.conf", "-p", "/tmp"]
DOCKERFILE
cat > "$build_context/nginx.conf" <<'NGINX'
pid /tmp/nginx.pid;
error_log stderr warn;
events {}
http {
    access_log off;
    client_body_temp_path /tmp/client_temp;
    proxy_temp_path /tmp/proxy_temp;
    fastcgi_temp_path /tmp/fastcgi_temp;
    uwsgi_temp_path /tmp/uwsgi_temp;
    scgi_temp_path /tmp/scgi_temp;
    server {
        listen 3000;
        server_name localhost;
        location / {
            root /workspace;
        }
    }
}
NGINX
"$runtime" build --tag "$image_tag" "$build_context"
if [[ $runtime == podman ]]; then
  "$runtime" push --digestfile "$registry_root/pushed.digest" --tls-verify=false "$image_tag"
  pushed_digest=$(<"$registry_root/pushed.digest")
  if [[ ! $pushed_digest =~ ^sha256:[a-f0-9]{64}$ ]]; then
    printf '%s\n' 'Podman did not provide a valid registry push digest.' >&2
    exit 1
  fi
  registry_digest=$(curl --fail --silent --show-error --head \
    --header 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json' \
    "http://127.0.0.1:5000/v2/homekhelper/openvscode-runtime-e2e/manifests/1" \
    | awk 'tolower($1)=="docker-content-digest:" {gsub("\\r", "", $2); print $2}')
  [[ $registry_digest == "$pushed_digest" ]] || {
    printf 'Registry tag digest %s does not match Podman push digest %s.\n' \
      "$registry_digest" "$pushed_digest" >&2
    exit 1
  }
  image_digest="localhost:5000/homekhelper/openvscode-runtime-e2e@$pushed_digest"
else
  "$runtime" push "$image_tag"
  image_digest=$("$runtime" image inspect --format '{{index .RepoDigests 0}}' "$image_tag")
fi
if [[ ! $image_digest =~ ^localhost:5000/homekhelper/openvscode-runtime-e2e@sha256:[a-f0-9]{64}$ ]]; then
  printf '%s\n' 'The local registry did not provide a digest-pinned fixture image.' >&2
  exit 1
fi
if [[ $runtime == podman ]]; then
  "$runtime" pull --tls-verify=false "$image_digest"
else
  "$runtime" pull "$image_digest"
fi

request_helper() {
  local request response
  request=$1
  response=$(printf '%s' "$request" | runuser -u homekhelper -- python3 -c '
import socket, sys
payload = sys.stdin.buffer.read()
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect("/run/homekhelper/privileged.sock")
sock.sendall(payload)
sock.shutdown(socket.SHUT_WR)
chunks = []
while True:
    chunk = sock.recv(65536)
    if not chunk:
        break
    chunks.append(chunk)
sys.stdout.buffer.write(b"".join(chunks))
')
  python3 -c 'import json,sys; r=json.load(sys.stdin); assert r == "applied" or isinstance(r,dict) and "containers" in r, r; print(r.get("containers",{}).get("output",""))' <<< "$response"
}

helper_payload() {
  python3 - "$runtime" "$1" "$session_id" "$image_digest" <<'PY'
import json
import sys

runtime, action, session_id, image_digest = sys.argv[1:]
command = {"action": action, "id": session_id}
if action == "create":
    command.update({"image": image_digest})
print(json.dumps({"open_vs_code": {"runtime": runtime, "command": command}}))
PY
}

endpoint_json=$(request_helper "$(helper_payload create)")
container_ip=$(python3 - "$endpoint_json" "$session_id" <<'PY'
import ipaddress
import json
import sys

endpoint = json.loads(sys.argv[1])
assert endpoint["container_id"] == f"hk-openvscode-{sys.argv[2]}"
host, port = endpoint["address"].rsplit(":", 1)
address = ipaddress.ip_address(host)
assert address.version == 4 and address.is_private and not address.is_loopback
assert int(port) == 3000
print(host)
PY
)
container_id=$("$runtime" inspect --format '{{.Id}}' "$container_name")
network_id=$("$runtime" network inspect --format '{{.Id}}' "$network_name")
test -n "$container_id"
test -n "$network_id"
"$runtime" inspect --format '{{json .}}' "$container_name" \
  | PYTHONPATH=/tmp/homekhelper-openvscode-fixture python3 -c '
import json,sys
import ipaddress
from openvscode_runtime_inspect import all_capabilities_are_dropped
item=json.load(sys.stdin)
assert item["State"]["Running"] is True
assert item["HostConfig"]["ReadonlyRootfs"] is True
assert item["Config"]["User"] == f"{sys.argv[1]}:{sys.argv[2]}"
assert item["HostConfig"]["Memory"] == 2 * 1024**3
assert item["HostConfig"]["PidsLimit"] == 256
cap_drop=item["HostConfig"]["CapDrop"]
if sys.argv[3] == "docker":
    assert all_capabilities_are_dropped(cap_drop), cap_drop
    assert "no-new-privileges:true" in item["HostConfig"]["SecurityOpt"]
expected_network=sys.argv[4]
networks=item["NetworkSettings"]["Networks"]
assert set(networks) == {expected_network}, networks
address=ipaddress.ip_address(networks[expected_network]["IPAddress"])
assert address.version == 4 and address.is_private and not address.is_loopback and not address.is_unspecified
assert item["HostConfig"]["Devices"] == []
mounts=item["Mounts"]
workspace=[mount for mount in mounts if mount["Destination"] == "/workspace"]
assert len(workspace) == 1 and workspace[0]["Type"] == "bind" and workspace[0]["RW"] is True
tmpfs=item["HostConfig"].get("Tmpfs", {})
assert "/tmp" in tmpfs and all(flag in tmpfs["/tmp"] for flag in ["nosuid", "nodev", "size=128m"]), tmpfs
assert len(mounts) == 1, mounts
assert item["HostConfig"]["PortBindings"] in (None, {}), item["HostConfig"]["PortBindings"]
published=item["NetworkSettings"]["Ports"] or {}
assert all(binding is None for binding in published.values()), published
' "$daemon_uid" "$daemon_gid" "$runtime" "$network_name"
cap_eff=$("$runtime" exec "$container_name" /bin/busybox awk \
  '/^CapEff:/ { print $2 }' /proc/1/status)
no_new_privileges=$("$runtime" exec "$container_name" /bin/busybox awk \
  '/^NoNewPrivs:/ { print $2 }' /proc/1/status)
PYTHONPATH=/tmp/homekhelper-openvscode-fixture python3 -c '
import sys
from openvscode_runtime_inspect import (
    effective_capabilities_are_zero,
    no_new_privileges_is_enabled,
)
assert effective_capabilities_are_zero(sys.argv[1]), sys.argv[1]
assert no_new_privileges_is_enabled(sys.argv[2]), sys.argv[2]
' "$cap_eff" "$no_new_privileges"
"$runtime" network inspect --format '{{.Internal}}' "$network_name" | grep --quiet '^true$'
body=''
for attempt in $(seq 1 20); do
  body=$(curl --fail --silent "http://$container_ip:3000/marker.txt" 2>/dev/null || true)
  [[ $body == 'OpenVSCode runtime fixture' ]] && break
  sleep 1
done
[[ $body == 'OpenVSCode runtime fixture' ]] || {
  printf '%s\n' 'The isolated workspace fixture was not served through its private bridge address.' >&2
  exit 1
}
"$runtime" exec "$container_name" /bin/busybox sh -c \
  'umask 077; printf "%s\\n" "Container workspace write" > /workspace/container-write-test.txt'
test "$(<"$workspace_root/$session_id/workspace/container-write-test.txt")" = 'Container workspace write'
test "$(stat --format '%u:%g:%a' "$workspace_root/$session_id/workspace/container-write-test.txt")" \
  = "$daemon_uid:$daemon_gid:600"

request_helper "$(helper_payload stop)"
test "$("$runtime" inspect --format '{{.State.Running}}' "$container_name")" = false
request_helper "$(helper_payload remove)"
if "$runtime" inspect "$container_name" >/dev/null 2>&1 \
    || "$runtime" network inspect "$network_name" >/dev/null 2>&1; then
  printf '%s\n' 'OpenVSCode helper removal left its container or isolated network behind.' >&2
  exit 1
fi

printf 'OpenVSCode isolated runtime lifecycle passed (%s).\n' "$runtime"
