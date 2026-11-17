#!/usr/bin/env bash
set -euo pipefail

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly vm_root="${TMPDIR:-/var/tmp}/homekhelper-openvscode-preflight-test-$$-$RANDOM"
readonly output_file=$(mktemp "${TMPDIR:-/var/tmp}/homekhelper-openvscode-preflight.XXXXXX")
trap 'rm -f -- "$output_file"' EXIT

set +e
env \
  -u HOMEKHELPER_VM_BASE_IMAGE \
  -u HOMEKHELPER_VM_BASE_IMAGE_SHA256 \
  -u HOMEKHELPER_SIGNED_CANDIDATE_DIR \
  HOMEKHELPER_RUN_CONTAINER_CADDY_VM_E2E=1 \
  HOMEKHELPER_VM_IMAGE_MODE=offline \
  HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=0 \
  HOMEKHELPER_CONTAINER_CADDY_VM_ROOT="$vm_root" \
  bash "$root_directory/tools/container_caddy_route_vm_e2e.sh" >"$output_file" 2>&1
result=$?
set -e

[[ $result == 2 ]] || {
  cat -- "$output_file" >&2
  printf 'Expected preflight exit 2, received %s.\n' "$result" >&2
  exit 1
}
for expected in \
  'OpenVSCode full E2E offline preflight failed; no VM has been created' \
  'HOMEKHELPER_VM_BASE_IMAGE:' \
  'HOMEKHELPER_VM_BASE_IMAGE_SHA256:' \
  'HOMEKHELPER_SIGNED_CANDIDATE_DIR:' \
  'gitpod/openvscode-server@sha256:5e7b8750749f282940a799ed59ccd02fac698ef6744f9113ac01c0ef8e76485e'; do
  if ! grep -Fq -- "$expected" "$output_file"; then
    cat -- "$output_file" >&2
    printf 'Preflight output omitted expected diagnostic: %s\n' "$expected" >&2
    exit 1
  fi
done
[[ ! -e $vm_root ]] || {
  printf 'Preflight unexpectedly created VM path: %s\n' "$vm_root" >&2
  exit 1
}
printf '%s\n' 'OpenVSCode offline preflight reports missing inputs before creating a VM.'
