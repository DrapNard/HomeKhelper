#!/usr/bin/env bash
set -Eeuo pipefail

readonly repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

usage() {
    cat <<'EOF'
Run the mandatory Linux CI checks locally, pinned to one allowed CPU.

Usage:
  tools/linux_ci_local.sh [--plan]

The full run requires Rust 1.97.1 (rustfmt and clippy), cargo-audit, Node.js/npm,
Python 3 with PyYAML, make, and a Linux taskset command. It may take a long time and use
substantial build disk space. It does not create VMs or touch physical storage.

--plan prints the local check sequence without executing it.
EOF
}

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    usage
    exit 0
fi

if [[ ${1:-} == --plan ]]; then
    cat <<'EOF'
One-core Linux CI local plan:
  cargo fetch --locked
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings -W clippy::undocumented_unsafe_blocks
  cargo test --workspace
  cargo build --workspace
  python3 tools/packaging_check.py (packaging check)
  python3 tools/aarch64_build_attestation_test.py (ARM64 signature and gate fixtures)
  python3 tools/api_e2e.py (API E2E)
  make plugins-generation-e2e (plugin-generation E2E)
  npm ci; Prettier check; node --check web/app.js
  cargo build --release -p homekhelperd; python3 tools/perf_budget.py --enforce (performance)
  make reproducibility-check (reproducible-release-binaries, independent-source builds of homekhelperd + corec)
  cargo audit
  NOT VERIFIED locally: independent GitHub runner A/B, native ARM64 runner/package upload,
                       optional SSH deployment builder, GitHub artifact provenance
EOF
    exit 0
fi

if [[ $# -ne 0 ]]; then
    usage >&2
    exit 2
fi

command -v taskset >/dev/null || {
    echo 'taskset is required to enforce the one-CPU limit' >&2
    exit 2
}
[[ -r /proc/self/status ]] || {
    echo 'this local Linux CI script requires /proc/self/status to select an allowed CPU' >&2
    exit 2
}
allowed_cpus=$(awk '/^Cpus_allowed_list:/ { print $2 }' /proc/self/status)
first_cpu=${allowed_cpus%%[-,]*}
[[ $first_cpu =~ ^[0-9]+$ ]] || {
    printf 'cannot select one CPU from Cpus_allowed_list: %s\n' "$allowed_cpus" >&2
    exit 2
}
if [[ $allowed_cpus != "$first_cpu" ]]; then
    exec taskset -c "$first_cpu" env \
        CARGO_BUILD_JOBS=1 \
        RUST_TEST_THREADS=1 \
        "$0"
fi

cd -- "$repo_root"
export CARGO_BUILD_JOBS=1
export RUST_TEST_THREADS=1

require_command() {
    command -v "$1" >/dev/null || {
        printf 'required local CI command is missing: %s\n' "$1" >&2
        exit 2
    }
}

for command in cargo rustc rustfmt clippy-driver python3 node npm make; do
    require_command "$command"
done
python3 -c 'import yaml' >/dev/null 2>&1 || {
    echo 'PyYAML is required by the reproducibility workflow regression test' >&2
    exit 2
}
cargo audit --version >/dev/null 2>&1 || {
    echo 'cargo-audit is required to reproduce the security-audit workflow job (install cargo-audit first)' >&2
    exit 2
}
[[ $(rustc --version) == 'rustc 1.97.1 '* ]] || {
    printf 'expected Rust 1.97.1 from rust-toolchain.toml, got: %s\n' "$(rustc --version)" >&2
    exit 2
}

run() {
    local label=$1
    shift
    printf '\n==> %s\n' "$label"
    "$@"
}

run 'Fetch the locked Rust dependency graph' cargo fetch --locked
run 'Rust formatting check' cargo fmt --all -- --check
run 'Rust clippy workspace gate' cargo clippy --workspace --all-targets -- -D warnings -W clippy::undocumented_unsafe_blocks
run 'Rust workspace tests' cargo test --workspace
run 'Rust workspace build' cargo build --workspace
run 'Linux package validation' python3 tools/packaging_check.py
run 'ARM64 signed provenance gate fixtures' python3 tools/aarch64_build_attestation_test.py
run 'API end-to-end smoke test' python3 tools/api_e2e.py
run 'Plugin generation end-to-end test' make plugins-generation-e2e

run 'Install locked web dependencies' npm ci
run 'Web formatting check' npm exec prettier -- --check 'web/**/*.{js,css,html}'
run 'Web JavaScript syntax check' node --check web/app.js

run 'Release daemon build for performance budget' cargo build --release -p homekhelperd
run 'Daemon performance budget' python3 tools/perf_budget.py --enforce
run 'Independent-source reproducible release builds' make reproducibility-check
run 'Rust dependency security audit' cargo audit

cat <<'EOF'

Local Linux CI checks completed.
GitHub independent-runner reproducibility: NOT VERIFIED locally (requires two independent GitHub hosts).
Native ARM64 release staging/upload: NOT VERIFIED locally (requires the configured native ARM64 runner).
Optional SSH deployment builder and GitHub artifact provenance: NOT VERIFIED unless their separate CI gates are configured and run.
EOF
