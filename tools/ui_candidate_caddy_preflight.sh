#!/usr/bin/env bash
# Read-only Caddy precondition for the verified-candidate browser integration gate.

ui_candidate_caddy_preflight() {
    local ssh_runner=${1:?provide the loopback VM ssh function}
    local remote_command
    remote_command=$(cat <<'REMOTE'
set -eu
fail() {
  printf 'Caddy preflight failed: %s\n' "$*" >&2
  exit 1
}

if ! systemctl is-active --quiet caddy.service; then
  state=$(systemctl is-active caddy.service 2>/dev/null || true)
  fail "caddy.service is ${state:-unavailable}"
fi
for path in /etc/caddy/Caddyfile /etc/caddy/Caddyfile.d \
    /etc/caddy/Caddyfile.d/homekhelper.caddy; do
  if [ -L "$path" ]; then
    fail "required path is a symlink: $path"
  fi
done
if [ ! -f /etc/caddy/Caddyfile ]; then
  fail 'required /etc/caddy/Caddyfile is missing or not a regular file'
fi
if [ ! -d /etc/caddy/Caddyfile.d ]; then
  fail 'required /etc/caddy/Caddyfile.d directory is missing'
fi
if [ ! -f /etc/caddy/Caddyfile.d/homekhelper.caddy ]; then
  fail 'required HomeKhelper Caddy include is missing or not a regular file'
fi
if ! grep --extended-regexp --quiet \
    '^[[:space:]]*import[[:space:]]+/etc/caddy/Caddyfile\.d/homekhelper\.caddy[[:space:]]*(#.*)?$' \
    /etc/caddy/Caddyfile; then
  fail 'the main Caddyfile does not import the HomeKhelper include'
fi
if ! command -v caddy >/dev/null 2>&1; then
  fail 'the Caddy executable is unavailable'
fi
if ! caddy adapt --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1; then
  fail 'the active Caddy configuration cannot be adapted'
fi
REMOTE
)

    if ! "$ssh_runner" "$remote_command"; then
        printf '%s\n' 'Caddy must be active with its imported HomeKhelper include before this browser gate can write guest state.' >&2
        return 1
    fi
}
