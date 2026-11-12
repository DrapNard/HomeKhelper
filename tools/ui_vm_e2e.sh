#!/usr/bin/env bash
# Copy and run the browser test only inside the disposable Debian VM.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"

# Browser coverage must be reproducible from the clean Debian VM snapshot rather than relying on
# Chromium having been left behind by another optional integration suite.
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    'if ! command -v chromium >/dev/null; then export TMPDIR=/var/tmp; apt-get update >/dev/null && apt-get install --yes chromium >/dev/null; fi'

scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -P "$ssh_port" tools/ui_browser_vm_e2e.py \
    "$ssh_target:/tmp/homekhelper-ui-browser-e2e.py"

# Send the credential on standard input so it is not exposed in remote command arguments.
printf '%s\0' "$HOMEKHELPER_VM_ADMIN_PASSWORD" |
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
        -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        'bash -c '"'"'IFS= read -r -d "" HOMEKHELPER_UI_PASSWORD; export HOMEKHELPER_UI_PASSWORD; exec python3 /tmp/homekhelper-ui-browser-e2e.py'"'"
