#!/usr/bin/env bash
# Backwards-compatible URL/path for the distribution-aware Linux bootstrap.
set -Eeuo pipefail

script_directory=''
if [[ -f ${BASH_SOURCE[0]:-} ]]; then
    script_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
fi
if [[ -n $script_directory && -f $script_directory/bootstrap-linux.sh ]]; then
    exec "$script_directory/bootstrap-linux.sh" "$@"
fi

temporary_script=$(mktemp /var/tmp/homekhelper-bootstrap-linux.XXXXXXXX)
cleanup() { rm -f -- "$temporary_script"; }
trap cleanup EXIT
curl --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 3 \
    --output "$temporary_script" \
    'https://raw.githubusercontent.com/DrapNard/HomeKhelper/main/packaging/bootstrap-linux.sh'
chmod 0700 "$temporary_script"
bash "$temporary_script" "$@"
