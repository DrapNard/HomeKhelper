#!/usr/bin/env bash
# Run the production OpenVSCode API and browser flow only inside the disposable Debian guest.
set -euo pipefail

[[ ${EUID:-$(id -u)} == 0 ]] || {
  printf '%s\n' 'Run this guest-only E2E as root inside the disposable VM.' >&2
  exit 2
}

readonly runtime="${HOMEKHELPER_OPENVSCODE_E2E_RUNTIME:-docker}"
readonly dashboard_origin='https://dashboard.homekhelper.test:8443'
readonly image='gitpod/openvscode-server@sha256:5e7b8750749f282940a799ed59ccd02fac698ef6744f9113ac01c0ef8e76485e'
readonly caddyfile='/etc/caddy/Caddyfile'
readonly override='/etc/systemd/system/homekhelperd.service.d/openvscode-e2e.conf'
readonly diagnostic_log='/var/log/homekhelper-openvscode-e2e.log'
readonly backup_root="$(mktemp -d /tmp/homekhelper-openvscode-config.XXXXXX)"
readonly caddy_backup="$backup_root/Caddyfile"
caddy_existed=false

umask 077
: >> "$diagnostic_log"
chmod 0600 "$diagnostic_log"
exec > >(tee -a "$diagnostic_log") 2>&1

cleanup() {
  local status=$?
  if ((status != 0)); then
    printf '%s\n' 'OpenVSCode failure diagnostics (bounded, redacted):' >&2
    journalctl --no-pager --unit=docker.service --lines=80 --output=cat 2>/dev/null \
      | sed -E \
        -e 's/hk-openvscode-[A-Za-z0-9-]+/[CONTAINER]/g' \
        -e 's/[0-9a-fA-F]{64}/[DIGEST]/g' \
        -e 's/([0-9]{1,3}\.){3}[0-9]{1,3}/[IP]/g' \
        -e 's#(/[^[:space:]]+){2,}#[PATH]#g' \
        -e 's/(token|password|secret)[^[:space:]]*/[REDACTED]/Ig' \
      | tail -n 40 >&2 || true
    local diagnostic_name helper_pid probe_started probe_status probe_elapsed names
    probe_started=$(date +%s%3N)
    if timeout --signal=TERM --kill-after=1s 5s "$runtime" info \
      --format '{{.ServerVersion}}' >/dev/null 2>&1; then
      probe_status=success
    else
      probe_status=error:$?
    fi
    probe_elapsed=$(( $(date +%s%3N) - probe_started ))
    printf 'OpenVSCode diagnostic docker_info outcome=%s elapsed_ms=%s\n' \
      "$probe_status" "$probe_elapsed" >&2
    helper_pid=$(systemctl show --property=MainPID --value homekhelper-privileged.service 2>/dev/null || true)
    diagnostic_name=$(python3 - "$runtime" "$helper_pid" <<'PY'
import pathlib
import re
import sys
import uuid

runtime, helper_pid = sys.argv[1:]
if not helper_pid.isdecimal() or helper_pid == "0":
    raise SystemExit(0)
for proc in pathlib.Path("/proc").glob("[0-9]*"):
    try:
        status = (proc / "status").read_text()
        parent = next(line.split()[1] for line in status.splitlines() if line.startswith("PPid:"))
        if parent != helper_pid:
            continue
        argv = (proc / "cmdline").read_bytes().decode(errors="replace").split("\0")
    except (OSError, StopIteration, UnicodeError):
        continue
    if pathlib.Path(argv[0]).name != runtime or len(argv) < 3 or argv[1] not in {"start", "inspect"}:
        continue
    name = argv[-1]
    match = re.fullmatch(r"hk-openvscode-([0-9a-fA-F-]{36})", name)
    if match:
        try:
            if str(uuid.UUID(match.group(1))) == match.group(1).lower():
                print(name)
                break
        except ValueError:
            pass
PY
)
    if [[ ! $diagnostic_name =~ ^hk-openvscode-[0-9a-fA-F-]{36}$ ]]; then
      diagnostic_name=
      probe_started=$(date +%s%3N)
      if names=$(timeout --signal=TERM --kill-after=1s 5s "$runtime" ps \
        --all --format '{{.Names}}' 2>/dev/null); then
        probe_status=success
      else
        probe_status=error:$?
        names=
      fi
      probe_elapsed=$(( $(date +%s%3N) - probe_started ))
      printf 'OpenVSCode diagnostic docker_ps outcome=%s elapsed_ms=%s\n' \
        "$probe_status" "$probe_elapsed" >&2
      while IFS= read -r name; do
        if [[ $name =~ ^hk-openvscode-[0-9a-fA-F-]{36}$ ]]; then
          diagnostic_name=$name
          break
        fi
      done <<< "$names"
    fi
    if [[ -n $diagnostic_name ]]; then
      probe_started=$(date +%s%3N)
      if timeout --signal=TERM --kill-after=1s 5s "$runtime" inspect \
        --format '{{.Name}}' "$diagnostic_name" >/dev/null 2>&1; then
        probe_status=success
      else
        probe_status=error:$?
      fi
      probe_elapsed=$(( $(date +%s%3N) - probe_started ))
      printf 'OpenVSCode diagnostic docker_inspect outcome=%s elapsed_ms=%s\n' \
        "$probe_status" "$probe_elapsed" >&2
    else
      printf '%s\n' 'OpenVSCode diagnostic docker_inspect outcome=skipped reason=no_managed_container' >&2
    fi
    systemctl --no-pager --full status docker.service homekhelper-privileged.service >&2 || true
    ps -C dockerd -C docker -o pid=,ppid=,stat=,wchan:32= >&2 || true
  fi
  if [[ $caddy_existed == true ]]; then
    systemctl stop homekhelperd.service || true
    local container_name session_id request
    while IFS= read -r container_name; do
      [[ $container_name == hk-openvscode-* ]] || continue
      session_id=${container_name#hk-openvscode-}
      [[ $session_id =~ ^[0-9a-fA-F-]{36}$ ]] || continue
      request=$(python3 -c 'import json,sys; print(json.dumps({"open_vs_code":{"runtime":sys.argv[1],"command":{"action":"remove","id":sys.argv[2]}}}))' "$runtime" "$session_id")
      printf '%s' "$request" | runuser -u homekhelper -- python3 -c '
import socket, sys
payload=sys.stdin.buffer.read()
sock=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect("/run/homekhelper/privileged.sock")
sock.sendall(payload)
sock.shutdown(socket.SHUT_WR)
while True:
    chunk=sock.recv(65536)
    if not chunk: break
    sys.stdout.buffer.write(chunk)
' >/dev/null 2>&1 || true
      rm -rf -- "/var/lib/homekhelper/files/openvscode/$session_id"
    done < <("$runtime" ps --all --format '{{.Names}}' 2>/dev/null || true)
    rm -f -- "$override"
    cp --preserve=mode,ownership -- "$caddy_backup" "$caddyfile"
    systemctl daemon-reload || true
    systemctl restart caddy.service || true
    systemctl restart homekhelperd.service || true
  fi
  rm -rf -- "$backup_root"
  exit "$status"
}
trap cleanup EXIT

case "$runtime" in
  docker|podman) ;;
  *) printf '%s\n' 'HOMEKHELPER_OPENVSCODE_E2E_RUNTIME must be docker or podman.' >&2; exit 2 ;;
esac
if [[ -e $override || -L $override ]]; then
  printf '%s\n' 'Refusing to overwrite an existing OpenVSCode E2E systemd override.' >&2
  exit 1
fi
if [[ ! -f $caddyfile || -L $caddyfile ]]; then
  printf '%s\n' 'Expected a regular guest Caddyfile before the OpenVSCode E2E.' >&2
  exit 1
fi
if "$runtime" ps --all --format '{{.Names}}' | grep --quiet '^hk-openvscode-'; then
  printf '%s\n' 'Refusing to run while an OpenVSCode container already exists in the guest.' >&2
  exit 1
fi
for port in 8443 39001 39002; do
  if ss -Hltn "sport = :$port" | grep --quiet .; then
    printf 'Refusing to use occupied guest TCP port %s for the OpenVSCode E2E.\n' "$port" >&2
    exit 1
  fi
done
"$runtime" image inspect "$image" >/dev/null 2>&1 || "$runtime" pull "$image"

cp --preserve=mode,ownership -- "$caddyfile" "$caddy_backup"
caddy_existed=true

install --directory --mode 0755 "$(dirname -- "$override")"
cat > "$override" <<ENVIRONMENT
[Service]
Environment=HOMEKHELPER_EXTERNAL_TLS=true
Environment=HOMEKHELPER_CADDY_RUNTIME=true
Environment=HOMEKHELPER_OPENVSCODE_RUNTIME=true
Environment=HOMEKHELPER_OPENVSCODE_ORIGIN_SUFFIX=editor.homekhelper.test
Environment=HOMEKHELPER_DASHBOARD_ORIGIN=$dashboard_origin
Environment=HOMEKHELPER_OPENVSCODE_IMAGE=$image
Environment=HOMEKHELPER_OPENVSCODE_WILDCARD_TLS_ROUTE_READY=true
Environment=HOMEKHELPER_OPENVSCODE_PUBLIC_PORT=8443
Environment=HOMEKHELPER_OPENVSCODE_GATEWAY_LISTEN=127.0.0.1:39002
ENVIRONMENT
if [[ $runtime == docker ]]; then
  printf '%s\n' 'Environment=HOMEKHELPER_DOCKER_RUNTIME=true' >> "$override"
else
  printf '%s\n' 'Environment=HOMEKHELPER_PODMAN_RUNTIME=true' >> "$override"
fi

cat > "$caddyfile" <<'CADDY'
https://dashboard.homekhelper.test:8443 {
  tls internal
  reverse_proxy 127.0.0.1:9080
}

https://*.editor.homekhelper.test:8443 {
  tls internal
  reverse_proxy 127.0.0.1:39002
}
CADDY

systemctl daemon-reload
systemctl restart caddy.service
systemctl restart homekhelperd.service
systemctl is-active --quiet caddy.service
systemctl is-active --quiet homekhelperd.service

for _ in $(seq 1 60); do
  curl --fail --silent --insecure --resolve dashboard.homekhelper.test:8443:127.0.0.1 \
    "$dashboard_origin/api/v1/health" >/dev/null && break
  sleep 1
done
curl --fail --silent --insecure --resolve dashboard.homekhelper.test:8443:127.0.0.1 \
  "$dashboard_origin/api/v1/health" >/dev/null
curl --fail --silent --insecure --resolve dashboard.homekhelper.test:8443:127.0.0.1 \
  "$dashboard_origin/" >/dev/null

export HOMEKHELPER_OPENVSCODE_E2E_RUNTIME="$runtime"
export HOMEKHELPER_OPENVSCODE_E2E_DASHBOARD_ORIGIN="$dashboard_origin"
export HOMEKHELPER_OPENVSCODE_E2E_PASSWORD="${HOMEKHELPER_OPENVSCODE_E2E_PASSWORD:?supply the disposable guest administrator password}"
test -s /tmp/openvscode_browser_vm_e2e.py
python3 /tmp/openvscode_browser_vm_e2e.py

printf 'OpenVSCode full guest E2E passed (%s, %s).\n' "$runtime" "$image"
