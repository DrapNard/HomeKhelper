#!/usr/bin/env bash
# Run the real Apple Container deployment, network, and stack browser flow on a disposable
# HomeKhelper test installation. This script never formats disks or changes host networking.
set -euo pipefail

: "${HOMEKHELPER_APPLE_CONTAINER_E2E:?set this to true to acknowledge a real macOS Container test}"
: "${HOMEKHELPER_UI_PASSWORD:?set the disposable HomeKhelper administrator password}"
: "${HOMEKHELPER_UI_CONTAINER_IMAGE:?set a SHA-256-pinned OCI image for the disposable test}"

if test "$HOMEKHELPER_APPLE_CONTAINER_E2E" != true; then
    printf '%s\n' 'HOMEKHELPER_APPLE_CONTAINER_E2E must be true' >&2
    exit 2
fi
if test "$(/usr/bin/sw_vers -productVersion | cut -d. -f1)" -lt 26; then
    printf '%s\n' 'Apple Container networks require macOS 26 or later' >&2
    exit 2
fi
if ! test -x /usr/local/bin/container; then
    printf '%s\n' 'Apple Container is not installed at /usr/local/bin/container' >&2
    exit 2
fi
if ! [[ "$HOMEKHELPER_UI_CONTAINER_IMAGE" =~ ^[A-Za-z0-9._/:@-]+@sha256:[A-Fa-f0-9]{64}$ ]]; then
    printf '%s\n' 'HOMEKHELPER_UI_CONTAINER_IMAGE must be an OCI image pinned with @sha256:<64 hex>' >&2
    exit 2
fi

if test -z "${HOMEKHELPER_CHROMIUM:-}"; then
    if test -x '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'; then
        export HOMEKHELPER_CHROMIUM='/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
    elif test -x '/Applications/Chromium.app/Contents/MacOS/Chromium'; then
        export HOMEKHELPER_CHROMIUM='/Applications/Chromium.app/Contents/MacOS/Chromium'
    else
        printf '%s\n' 'set HOMEKHELPER_CHROMIUM to a Chromium-family browser executable' >&2
        exit 2
    fi
fi

# `ui_browser_vm_e2e.py` carries out authenticated browser operations and removes the temporary
# workload, stack metadata, network, launcher, and catalog record even when assertions fail.
export HOMEKHELPER_UI_CONTAINER_RUNTIME=apple_container
exec python3 "$(dirname "$0")/ui_browser_vm_e2e.py"
