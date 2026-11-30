#!/usr/bin/env bash
# Run Docker Hub discovery through a guest-local HTTP fixture and deploy only an image already
# cached by Podman in the disposable Debian VM. No registry or external network access is needed.
set -euo pipefail

readonly root_directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly daemon_binary="${CARGO_TARGET_DIR:-$root_directory/target}/debug/homekhelperd"

export CARGO_BUILD_JOBS=1
nice -n 19 taskset -c 2 cargo build --locked -p homekhelperd \
  --features docker-hub-test-endpoints

HOMEKHELPER_DOCKER_HUB_TEST_DAEMON="$daemon_binary" \
  "$root_directory/tools/docker_hub_store_browser_vm_e2e.sh"
