#!/usr/bin/env bash
# Check ARM64 acceptance-gate safety controls without starting QEMU or touching an image.
set -Eeuo pipefail

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly runner="$source_root/tools/verified_install_aarch64_qemu_e2e.sh"
readonly temporary_directory=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-arm64-gate-check.XXXXXXXX")
trap 'rm -rf -- "$temporary_directory"' EXIT

"$runner" --help > "$temporary_directory/help.txt"
grep --fixed-strings --quiet 'single-vCPU QEMU TCG' "$temporary_directory/help.txt"
grep --fixed-strings --quiet 'HOMEKHELPER_AARCH64_BTRFS_BASE_QCOW2' "$temporary_directory/help.txt"
grep --fixed-strings --quiet 'HOMEKHELPER_AARCH64_BUILD_MANIFEST' "$temporary_directory/help.txt"
grep --fixed-strings --quiet 'GitHub Releases provide the published archive' "$temporary_directory/help.txt"

if env -u HOMEKHELPER_RUN_VERIFIED_INSTALL_AARCH64_QEMU_E2E \
    -u HOMEKHELPER_AARCH64_VM_BASE_QCOW2 \
    -u HOMEKHELPER_AARCH64_ARTIFACT_DIRECTORY \
    -u HOMEKHELPER_AARCH64_VM_SSH_KEY \
    "$runner" > "$temporary_directory/opt-in.out" 2> "$temporary_directory/opt-in.err"; then
    printf '%s\n' 'ARM64 QEMU runner started without explicit opt-in' >&2
    exit 1
fi
grep --fixed-strings --quiet 'explicit opt-in' "$temporary_directory/opt-in.err"

python3 - "$runner" <<'PY'
from pathlib import Path
import sys

script = Path(sys.argv[1]).read_text()
builder = (Path(sys.argv[1]).parent / "create_aarch64_build_manifest.py").read_text()
required = (
    '-machine virt,accel=tcg',
    '-smp 1',
    'restrict=on,hostfwd=tcp:127.0.0.1:',
    'qemu-img create -f qcow2 -F qcow2 -b',
    'verify_aarch64_build_manifest.py',
    'source checkout must be clean',
    'HOMEKHELPER_AARCH64_BUILD_MANIFEST',
    'file=$overlay_image',
    'file -b -- "$candidate"',
    'base image must be a regular non-symlink file',
    'test "$VERSION_ID" = 13',
    'test "$(uname -m)" = aarch64',
    'rollback restored the previous files and service state',
    'HOMEKHELPER_AARCH64_BTRFS_BASE_QCOW2',
)
missing = [part for part in required if part not in script]
if missing:
    raise SystemExit(f'ARM64 acceptance runner is missing safety/assertion markers: {missing}')
if 'mkfs.' in script or 'file=$base_image' in script or 'file=$btrfs_image' in script:
    raise SystemExit('ARM64 acceptance runner must never format or directly boot-write its supplied base')
for marker in ('platform.machine()', 'aarch64-unknown-linux-gnu', 'cargo', '--release', '--offline', '--locked', '--jobs', 'sha256(first_path) != sha256(second_path)'):
    if marker not in builder:
        raise SystemExit(f'ARM64 provenance builder is missing required source/build guard: {marker}')
for forbidden in ('openssl', 'pkeyutl', 'private_key', 'Ed25519'):
    if forbidden in builder:
        raise SystemExit(f'ARM64 provenance builder must not use artifact signing: {forbidden}')
print('ARM64 QEMU acceptance gate safety and coverage checks passed.')
PY
python3 "$source_root/tools/aarch64_build_manifest_test.py"
