#!/usr/bin/env bash
# Run the production OpenVSCode API and browser flow only inside the disposable Debian guest.
set -euo pipefail

[[ ${EUID:-$(id -u)} == 0 ]] || {
  printf '%s\n' 'Run this guest-only E2E as root inside the disposable VM.' >&2
  exit 2
}

readonly runtime="${HOMEKHELPER_OPENVSCODE_E2E_RUNTIME:-docker}"
readonly public_port="${HOMEKHELPER_OPENVSCODE_E2E_PUBLIC_PORT:-8443}"
readonly caddy_port="${HOMEKHELPER_OPENVSCODE_E2E_CADDY_PORT:-8443}"
readonly guest_dashboard_origin="https://dashboard.homekhelper.test:$caddy_port"
readonly dashboard_origin="${HOMEKHELPER_OPENVSCODE_E2E_DASHBOARD_ORIGIN:-https://dashboard.homekhelper.test:$public_port}"
readonly host_client="${HOMEKHELPER_OPENVSCODE_E2E_HOST_CLIENT:-0}"
readonly offline_mode="${HOMEKHELPER_VM_OFFLINE:-1}"
readonly allow_external_network="${HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK:-0}"
readonly image='gitpod/openvscode-server@sha256:5e7b8750749f282940a799ed59ccd02fac698ef6744f9113ac01c0ef8e76485e'
readonly caddyfile='/etc/caddy/Caddyfile'
readonly caddy_include='/etc/caddy/Caddyfile.d/homekhelper.caddy'
readonly caddy_include_directory='/etc/caddy/Caddyfile.d'
readonly override='/etc/systemd/system/homekhelperd.service.d/openvscode-e2e.conf'
readonly override_directory="$(dirname -- "$override")"
readonly diagnostic_log='/var/log/homekhelper-openvscode-e2e.log'
readonly backup_root="$(mktemp -d /tmp/homekhelper-openvscode-config.XXXXXX)"
readonly caddy_backup="$backup_root/Caddyfile"
readonly caddy_include_backup="$backup_root/homekhelper.caddy"
readonly host_client_ready='/run/homekhelper/openvscode-host-client.ready'
readonly host_client_done='/run/homekhelper/openvscode-host-client.done'
caddy_existed=false
caddy_include_existed=false
caddy_include_directory_existed=false
caddy_original_state='inactive'
override_directory_existed=false

redact_openvscode_diagnostic_output() {
  sed -E \
    -e 's#([?&][^&=]*(token|ticket|secret|password|csrf|key)=)[^&[:space:]\"]*#\1[REDACTED]#Ig' \
    -e 's#("[^"]*(token|ticket|secret|password|csrf|authorization|credential|key)"[[:space:]]*:[[:space:]]*")[^"]*"#\1[REDACTED]"#Ig' \
    -e 's/(authorization[=:][[:space:]]*bearer[[:space:]]+)[^[:space:],"]+/\1[REDACTED]/Ig' \
    -e 's/((token|ticket|secret|password|csrf|authorization|credential|key)([=:])[[:space:]]*)[^[:space:],"]+/\1[REDACTED]/Ig' \
    -e 's#(^|[=[:space:]\"])(/[[:alnum:]_.@+-]+){2,}#\1[PATH]#g'
}

umask 077
: >> "$diagnostic_log"
chmod 0600 "$diagnostic_log"
exec > >(tee -a "$diagnostic_log") 2>&1

cleanup() {
  local status=$?
  if ((status != 0)); then
    printf '%s\n' 'OpenVSCode failure diagnostics (bounded, redacted):' >&2
    timeout --signal=TERM --kill-after=1s 5s journalctl --no-pager \
      --unit=caddy.service --lines=80 --output=cat 2>/dev/null \
      | grep -Ei 'error|failed|invalid|unknown directive|adapt|parsing' \
      | redact_openvscode_diagnostic_output \
      | head -c 8192 >&2 || true
    timeout --signal=TERM --kill-after=1s 5s journalctl --no-pager \
      --unit=homekhelperd.service --lines=120 --output=short-iso-precise \
      | grep -E 'OpenVSCode|homekhelperd daemon started' \
      | redact_openvscode_diagnostic_output \
      | head -c 8192 >&2 || true
    printf '%s\n' 'OpenVSCode privileged-helper journal (filtered, bounded, redacted):' >&2
    timeout --signal=TERM --kill-after=1s 5s journalctl --no-pager \
      --unit=homekhelper-privileged.service --lines=120 --output=short-iso-precise 2>/dev/null \
      | grep -i 'openvscode' \
      | redact_openvscode_diagnostic_output \
      | head -c 8192 >&2 || true
    if [[ -f /var/log/caddy/homekhelper-openvscode-e2e-access.json \
      && ! -L /var/log/caddy/homekhelper-openvscode-e2e-access.json ]]; then
      timeout --signal=TERM --kill-after=1s 5s tail -n 40 \
        /var/log/caddy/homekhelper-openvscode-e2e-access.json \
        | redact_openvscode_diagnostic_output \
        | head -c 8192 >&2 || true
    fi
    timeout --signal=TERM --kill-after=1s 5s journalctl --no-pager \
      --unit=docker.service --lines=80 --output=cat 2>/dev/null \
      | sed -E \
        -e 's/hk-openvscode-[A-Za-z0-9-]+/[CONTAINER]/g' \
        -e 's/[0-9a-fA-F]{64}/[DIGEST]/g' \
        -e 's/([0-9]{1,3}\.){3}[0-9]{1,3}/[IP]/g' \
      | redact_openvscode_diagnostic_output \
      | head -c 8192 >&2 || true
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
        --all --filter name=hk-openvscode- --format '{{.Names}}' 2>/dev/null \
        | head -n 20); then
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
        --format '{{.State.Status}} exit={{.State.ExitCode}} error={{.State.Error}} started={{.State.StartedAt}} finished={{.State.FinishedAt}}' \
        "$diagnostic_name" 2>&1 \
        | redact_openvscode_diagnostic_output \
        | head -c 4096 >&2; then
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
    timeout --signal=TERM --kill-after=1s 5s systemctl show \
      --property=Id,ActiveState,SubState,Result,MainPID \
      docker.service homekhelper-privileged.service 2>/dev/null \
      | head -c 4096 >&2 || true
    timeout --signal=TERM --kill-after=1s 5s ps -C dockerd -C docker \
      -o pid=,ppid=,stat=,wchan:32= 2>/dev/null \
      | head -c 2048 >&2 || true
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
    cp --preserve=mode,ownership,timestamps -- "$caddy_backup" "$caddyfile"
    if [[ $caddy_include_existed == true ]]; then
      install --directory --mode 0755 "$caddy_include_directory"
      cp --preserve=mode,ownership,timestamps -- "$caddy_include_backup" "$caddy_include"
    else
      rm -f -- "$caddy_include"
      if [[ $caddy_include_directory_existed == false ]]; then
        rmdir -- "$caddy_include_directory" 2>/dev/null || true
      fi
    fi
    if [[ $override_directory_existed == false ]]; then
      rmdir -- "$override_directory" 2>/dev/null || true
    fi
    systemctl daemon-reload || true
    case "$caddy_original_state" in
      active) systemctl restart caddy.service || true ;;
      failed)
        systemctl reset-failed caddy.service || true
        systemctl start caddy.service || true
        ;;
      *) systemctl stop caddy.service || true ;;
    esac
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
[[ $host_client == 0 || $host_client == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_OPENVSCODE_E2E_HOST_CLIENT must be 0 or 1.' >&2
  exit 2
}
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
    'WARNING: the guest can contact configured Debian mirrors and public OCI registries to pull the pinned OpenVSCode image.' \
    'The test Caddy route uses internal TLS; it does not need an external ACME certificate authority.' >&2
fi
: "${HOMEKHELPER_OPENVSCODE_E2E_PASSWORD:?supply the disposable guest administrator password}"
if [[ $host_client == 0 ]]; then
  readonly browser_helper='/tmp/ui_browser_vm_e2e.py'
  readonly chromium="${HOMEKHELPER_CHROMIUM:-/usr/bin/chromium}"
  if ! test -s /tmp/openvscode_browser_vm_e2e.py \
    || [[ ! -f /tmp/openvscode_browser_vm_e2e.py || -L /tmp/openvscode_browser_vm_e2e.py ]]; then
    printf '%s\n' 'Refusing to modify guest services: /tmp/openvscode_browser_vm_e2e.py is missing or unsafe.' >&2
    exit 1
  fi
  if [[ $(stat --format='%u' -- /tmp/openvscode_browser_vm_e2e.py) != 0 ]]; then
    printf '%s\n' 'Refusing to run browser test code not owned by root.' >&2
    exit 1
  fi
  if [[ ! -f $browser_helper || -L $browser_helper || ! -s $browser_helper ]]; then
    printf 'Refusing to modify guest services: required browser helper is missing or unsafe: %s\n' \
      "$browser_helper" >&2
    exit 1
  fi
  if [[ $(stat --format='%u' -- "$browser_helper") != 0 ]]; then
    printf 'Refusing to run browser helper code not owned by root: %s\n' "$browser_helper" >&2
    exit 1
  fi
  if [[ ! -x $chromium ]]; then
    printf 'Refusing to modify guest services: Chromium is unavailable at %s.\n' "$chromium" >&2
    exit 1
  fi
  if ! HOMEKHELPER_OPENVSCODE_E2E_PASSWORD="$HOMEKHELPER_OPENVSCODE_E2E_PASSWORD" \
    python3 -c 'import sys; sys.path.insert(0, "/tmp"); import openvscode_browser_vm_e2e, ui_browser_vm_e2e'; then
    printf '%s\n' 'Refusing to modify guest services: the browser E2E Python imports failed.' >&2
    exit 1
  fi
fi
[[ $public_port =~ ^[0-9]{1,5}$ ]] && ((public_port > 0 && public_port <= 65535)) || {
  printf '%s\n' 'HOMEKHELPER_OPENVSCODE_E2E_PUBLIC_PORT is invalid.' >&2
  exit 2
}
[[ $caddy_port =~ ^[0-9]{1,5}$ ]] && ((caddy_port > 0 && caddy_port <= 65535)) || {
  printf '%s\n' 'HOMEKHELPER_OPENVSCODE_E2E_CADDY_PORT is invalid.' >&2
  exit 2
}
if [[ $host_client == 0 && $public_port != "$caddy_port" ]]; then
  printf '%s\n' 'Local Chromium mode requires PUBLIC_PORT to match CADDY_PORT.' >&2
  exit 2
fi
if [[ $dashboard_origin != "https://dashboard.homekhelper.test:$public_port" ]]; then
  printf '%s\n' 'Dashboard origin and advertised public port must match.' >&2
  exit 2
fi
if [[ -e $override || -L $override ]]; then
  printf '%s\n' 'Refusing to overwrite an existing OpenVSCode E2E systemd override.' >&2
  exit 1
fi
if [[ ! -f $caddyfile || -L $caddyfile ]]; then
  printf '%s\n' 'Expected a regular guest Caddyfile before the OpenVSCode E2E.' >&2
  exit 1
fi
if [[ $offline_mode == 1 ]] && ! command -v caddy >/dev/null; then
  printf '%s\n' 'Offline OpenVSCode E2E requires Caddy to be preinstalled in the guest.' >&2
  exit 2
fi
if "$runtime" ps --all --format '{{.Names}}' | grep --quiet '^hk-openvscode-'; then
  printf '%s\n' 'Refusing to run while an OpenVSCode container already exists in the guest.' >&2
  exit 1
fi
for port in "$caddy_port" 18080 39001 39002; do
  if ss -Hltn "sport = :$port" | grep --quiet .; then
    printf 'Refusing to use occupied guest TCP port %s for the OpenVSCode E2E.\n' "$port" >&2
    exit 1
  fi
done
if ! "$runtime" image inspect "$image" >/dev/null 2>&1; then
  if [[ $offline_mode == 1 ]]; then
    printf 'Offline OpenVSCode E2E requires the pinned image preloaded: %s\n' "$image" >&2
    exit 2
  fi
  "$runtime" pull "$image"
fi

if [[ -L $caddyfile || ! -f $caddyfile || -L $caddy_include_directory || -L $caddy_include || -L $override ]]; then
  printf '%s\n' 'Refusing to replace missing or symlinked Caddy test state.' >&2
  exit 1
fi
if [[ -e $override ]]; then
  printf '%s\n' 'Refusing to overwrite an existing OpenVSCode E2E systemd override.' >&2
  exit 1
fi
caddy_original_state=$(systemctl is-active caddy.service 2>/dev/null || true)
caddy_include_directory_existed=$([[ -d $caddy_include_directory ]] && printf true || printf false)
override_directory_existed=$([[ -d $override_directory ]] && printf true || printf false)
if [[ -e $caddy_include ]]; then
  [[ -f $caddy_include ]] || {
    printf '%s\n' 'Refusing to replace non-regular HomeKhelper Caddy include.' >&2
    exit 1
  }
  cp --preserve=mode,ownership,timestamps -- "$caddy_include" "$caddy_include_backup"
  caddy_include_existed=true
fi
cp --preserve=mode,ownership,timestamps -- "$caddyfile" "$caddy_backup"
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
Environment=HOMEKHELPER_OPENVSCODE_PUBLIC_PORT=$public_port
Environment=HOMEKHELPER_OPENVSCODE_GATEWAY_LISTEN=127.0.0.1:39002
ENVIRONMENT
if [[ $runtime == docker ]]; then
  printf '%s\n' 'Environment=HOMEKHELPER_DOCKER_RUNTIME=true' >> "$override"
else
  printf '%s\n' 'Environment=HOMEKHELPER_PODMAN_RUNTIME=true' >> "$override"
fi

install --directory --mode 0755 "$caddy_include_directory"
cat > "$caddyfile" <<'CADDY'
{
  auto_https disable_redirects
}

127.0.0.1:18080 {
  respond "HomeKhelper OpenVSCode E2E"
}

import /etc/caddy/Caddyfile.d/homekhelper.caddy
CADDY
cat > "$caddy_include" <<CADDY
https://dashboard.homekhelper.test:$caddy_port {
  tls internal
  log {
    output file /var/log/caddy/homekhelper-openvscode-e2e-access.json
    format filter {
      wrap json
      fields {
        request>uri delete
        request>headers delete
        resp_headers delete
      }
    }
  }
  reverse_proxy 127.0.0.1:9080
}

https://*.editor.homekhelper.test:$caddy_port {
  tls internal
  reverse_proxy 127.0.0.1:39002
}
CADDY
chmod 0644 "$caddyfile" "$caddy_include"

caddy validate --config "$caddyfile" --adapter caddyfile
systemctl daemon-reload
systemctl restart caddy.service
systemctl restart homekhelperd.service
systemctl is-active --quiet caddy.service
systemctl is-active --quiet homekhelperd.service

for _ in $(seq 1 60); do
  curl --fail --silent --insecure --resolve "dashboard.homekhelper.test:$caddy_port:127.0.0.1" \
    "$guest_dashboard_origin/api/v1/health" >/dev/null && break
  sleep 1
done
curl --fail --silent --insecure --resolve "dashboard.homekhelper.test:$caddy_port:127.0.0.1" \
  "$guest_dashboard_origin/api/v1/health" >/dev/null
curl --fail --silent --insecure --resolve "dashboard.homekhelper.test:$caddy_port:127.0.0.1" \
  "$guest_dashboard_origin/" >/dev/null

export HOMEKHELPER_OPENVSCODE_E2E_RUNTIME="$runtime"
export HOMEKHELPER_OPENVSCODE_E2E_DASHBOARD_ORIGIN="$dashboard_origin"
export HOMEKHELPER_OPENVSCODE_E2E_PUBLIC_PORT="$public_port"
export HOMEKHELPER_OPENVSCODE_E2E_PASSWORD
if [[ $host_client == 1 ]]; then
  rm -f -- "$host_client_ready" "$host_client_done"
  install --directory --mode 0755 /run/homekhelper
  touch "$host_client_ready"
  printf 'OpenVSCode guest ready: caddy_port=%s public_origin=%s\n' "$caddy_port" "$dashboard_origin"
  for _ in $(seq 1 900); do
    [[ -f $host_client_done ]] && break
    sleep 1
  done
  if [[ ! -f $host_client_done ]]; then
    printf '%s\n' 'Host browser did not report completion before the E2E deadline.'
    exit 1
  fi
  result=$(<"$host_client_done")
  rm -f -- "$host_client_ready" "$host_client_done"
  [[ $result == passed ]] || {
    printf 'Host Chromium/CDP E2E reported failure (%s).\n' "$result"
    exit 1
  }
  printf 'OpenVSCode external host browser phase completed (%s).\n' "$runtime"
else
  python3 /tmp/openvscode_browser_vm_e2e.py
fi

printf 'OpenVSCode full guest E2E passed (%s, %s).\n' "$runtime" "$image"
