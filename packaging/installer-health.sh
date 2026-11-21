#!/usr/bin/env bash
# Readiness probe for the Debian installer when curl is unavailable.

homekhelper_health_json_is_ok() {
    local body=$1
    python3 -c '
import json, sys
try:
    payload = json.load(sys.stdin)
except (ValueError, TypeError):
    raise SystemExit(1)
raise SystemExit(0 if isinstance(payload, dict) and payload.get("status") == "ok" else 1)
' <<<"$body"
}

homekhelper_probe_health_without_curl() {
    local port=${1:-9080} response status_line body
    [[ $port =~ ^[0-9]{1,5}$ ]] && ((10#$port >= 1 && 10#$port <= 65535)) || return 1

    response=$(timeout --signal=KILL 3 bash -c '
        set -eu
        exec 3<>"/dev/tcp/127.0.0.1/$1"
        printf "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" >&3
        head -c 8192 <&3
    ' homekhelper-health-probe "$port") || return 1

    status_line=${response%%$'\r\n'*}
    [[ $status_line =~ ^HTTP/1\.[01][[:space:]]+200([[:space:]]|$) ]] || return 1
    [[ $response == *$'\r\n\r\n'* ]] || return 1
    body=${response#*$'\r\n\r\n'}
    homekhelper_health_json_is_ok "$body"
}
