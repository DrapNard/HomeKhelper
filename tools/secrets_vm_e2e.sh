#!/usr/bin/env bash
# Verify encrypted SecretStore behavior only in the disposable Debian VM.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -p "$ssh_port" "$ssh_target" 'bash -s' <<'REMOTE'
set -euo pipefail
root=$(mktemp -d /tmp/homekhelper-secrets-e2e.XXXXXX)
cleanup() {
  rm -rf -- "$root"
}
trap cleanup EXIT
chown homekhelper:homekhelper "$root"
secret=$(openssl rand -hex 24)
rotated_secret=$(openssl rand -hex 24)
printf '%s' "$secret" |
  runuser -u homekhelper -- /usr/bin/homectl secret put integration e2e \
    --state-path "$root/homekhelper.db" >/dev/null 2>"$root/stderr"
test -f "$root/secrets/integration/e2e.secret"
test "$(stat -c '%a' "$root/secrets/integration/e2e.secret")" = 600
test "$(stat -c '%U:%G' "$root/secrets/integration/e2e.secret")" = homekhelper:homekhelper
! grep -R -F -- "$secret" "$root"
grep --fixed-strings --quiet 'stored secret integration/e2e' "$root/stderr"
printf '%s' "$rotated_secret" |
  runuser -u homekhelper -- /usr/bin/homectl secret rotate integration e2e \
    --state-path "$root/homekhelper.db" >/dev/null 2>>"$root/stderr"
! grep -R -F -- "$rotated_secret" "$root"
grep --fixed-strings --quiet 'rotated secret integration/e2e' "$root/stderr"
REMOTE
printf '%s\n' 'SecretStore VM integration test passed.'
