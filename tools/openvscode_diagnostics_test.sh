#!/usr/bin/env bash
set -euo pipefail

readonly root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly source_script="$root/tools/openvscode_full_vm_e2e.sh"
readonly host_wrapper="$root/tools/container_caddy_route_vm_e2e.sh"

redactor=$(sed -n \
  '/^redact_openvscode_diagnostic_output() {$/,/^}$/p' "$source_script")
[[ -n $redactor ]] || {
  printf '%s\n' 'OpenVSCode E2E diagnostic redactor is missing.' >&2
  exit 1
}
eval "$redactor"

sample='GET /?__hk_ticket=route-secret-value Authorization: Bearer bearer-secret-value {"access_token":"json-secret-value","api_key":"api-secret-value","private_key":"private-secret-value","ssh_key":"ssh-secret-value","path":"/home/alice/private/notes.txt"} SSH_KEY=env-ssh-secret workspace=/var/lib/homekhelper/files/openvscode/session-123/workspace'
output=$(printf '%s\n' "$sample" | redact_openvscode_diagnostic_output)

for secret in route-secret-value bearer-secret-value json-secret-value api-secret-value private-secret-value ssh-secret-value env-ssh-secret; do
  if [[ $output == *"$secret"* ]]; then
    printf 'OpenVSCode diagnostic leaked secret value: %s\n' "$secret" >&2
    exit 1
  fi
done
for private_path in /home/alice/private/notes.txt /var/lib/homekhelper/files/openvscode/session-123/workspace; do
  if [[ $output == *"$private_path"* ]]; then
    printf 'OpenVSCode diagnostic leaked sensitive path: %s\n' "$private_path" >&2
    exit 1
  fi
done
[[ $output == *'[REDACTED]'* && $output == *'[PATH]'* ]] || {
  printf 'OpenVSCode diagnostic redaction output was incomplete: %s\n' "$output" >&2
  exit 1
}

grep -Fq -- '--unit=homekhelper-privileged.service' "$source_script"
grep -Fq -- '{{.State.Status}} exit={{.State.ExitCode}} error={{.State.Error}}' "$source_script"
grep -Fq -- 'head -c 8192' "$source_script"
grep -Fq -- 'head -c 4096' "$source_script"
grep -Fq -- 'failure_stage=tunnel' "$host_wrapper"
grep -Fq -- 'failure_stage=browser' "$host_wrapper"
grep -Fq -- 'python3 tools/openvscode_browser_vm_e2e.py >"$browser_log" 2>&1' "$host_wrapper"
grep -Fq -- 'openvscode-docker-browser.log' "$host_wrapper"
grep -Fq -- 'Host Chromium/CDP E2E reported failure (%s).' "$source_script"

printf '%s\n' 'OpenVSCode failure diagnostics redact secrets and paths and remain bounded.'
