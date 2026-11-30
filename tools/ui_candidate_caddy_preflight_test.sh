#!/usr/bin/env bash
set -euo pipefail

readonly tools_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source "$tools_directory/ui_candidate_caddy_preflight.sh"

remote_calls=0
remote_command=''
guest_mutations=0
diagnostic_file=$(mktemp)
trap 'rm -f -- "$diagnostic_file"' EXIT
ssh_vm() {
    [[ $# == 1 ]] || return 90
    remote_calls=$((remote_calls + 1))
    remote_command=$1
    [[ $remote_command == *'systemctl is-active --quiet caddy.service'* ]] || return 91
    [[ $remote_command == *'/etc/caddy/Caddyfile.d/homekhelper.caddy'* ]] || return 92
    [[ $remote_command == *'Caddy preflight failed:'* ]] || return 93
    for forbidden in apt-get 'systemctl start' 'systemctl stop' 'systemctl reload' \
        'systemctl restart' 'mkdir ' 'install ' 'rm ' 'chmod ' 'scp '; do
        [[ $remote_command != *"$forbidden"* ]] || return 94
    done
    printf '%s\n' 'Caddy preflight failed: caddy.service is failed' >&2
    return 1
}

if ui_candidate_caddy_preflight ssh_vm 2>"$diagnostic_file"; then
    printf '%s\n' 'failed Caddy state unexpectedly passed its preflight' >&2
    exit 1
fi
diagnostic=$(<"$diagnostic_file")
[[ $remote_calls == 1 ]] || {
    printf 'expected one read-only VM preflight, received %s\n' "$remote_calls" >&2
    exit 1
}
[[ $guest_mutations == 0 ]] || {
    printf 'guest mutation began after failed Caddy preflight: %s\n' "$guest_mutations" >&2
    exit 1
}
[[ $diagnostic == *'caddy.service is failed'* && $diagnostic == *'before this browser gate can write guest state'* ]] || {
    printf 'Caddy failure diagnostic is incomplete: %s\n' "$diagnostic" >&2
    exit 1
}

readonly orchestration=$(<"$tools_directory/ui_vm_e2e.sh")
readonly preflight_position=${orchestration%%'ui_candidate_caddy_preflight ssh_vm'*}
if [[ $orchestration == "$preflight_position" ]]; then
    printf '%s\n' 'candidate UI gate does not invoke the Caddy preflight' >&2
    exit 1
fi
readonly before_preflight=${#preflight_position}
readonly first_guest_write=${orchestration#*'ui_candidate_caddy_preflight ssh_vm'}
for mutation in "ssh_vm 'if ! command -v chromium" 'ssh_vm "install --directory' 'scp -F'; do
    if [[ ${#first_guest_write} -eq 0 || $orchestration != *"$mutation"* ]]; then
        printf 'candidate UI gate is missing expected mutation step: %s\n' "$mutation" >&2
        exit 1
    fi
    mutation_position=${orchestration%%"$mutation"*}
    if (( ${#mutation_position} < before_preflight )); then
        printf 'guest mutation occurs before Caddy guard: %s\n' "$mutation" >&2
        exit 1
    fi
done

printf '%s\n' 'UI candidate Caddy preflight refuses a failed provider before guest writes.'
