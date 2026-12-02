#!/usr/bin/env bash
# Backwards-compatible path for the distribution-aware Linux source builder.
set -Eeuo pipefail

script_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec "$script_directory/build-from-tag-linux.sh" "$@"
