#!/usr/bin/env bash
set -Eeuo pipefail

readonly repository_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly readiness_script="$repository_root/packaging/fedora-selinux-readiness.sh"
readonly temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-selinux-readiness.XXXXXXXX")
trap 'rm -rf -- "$temporary_root"' EXIT

mkdir -- "$temporary_root/empty-path" "$temporary_root/fake-bin"

if PATH="$temporary_root/empty-path" /bin/bash "$readiness_script" \
    >"$temporary_root/unavailable.stdout" 2>"$temporary_root/unavailable.stderr"; then
    printf '%s\n' 'SELinux readiness unexpectedly passed when detection tools were unavailable' >&2
    exit 1
fi
[[ $(<"$temporary_root/unavailable.stderr") == *'cannot establish SELinux state'* ]] \
    || { printf '%s\n' 'missing SELinux tools did not produce an explicit fail-closed diagnostic' >&2; exit 1; }

cat > "$temporary_root/fake-bin/selinuxenabled" <<'EOF'
#!/bin/sh
exit 0
EOF
cat > "$temporary_root/fake-bin/getenforce" <<'EOF'
#!/bin/sh
printf '%s\n' Enforcing
EOF
chmod 0755 "$temporary_root/fake-bin/selinuxenabled" "$temporary_root/fake-bin/getenforce"

if PATH="$temporary_root/fake-bin" /bin/bash "$readiness_script" \
    >"$temporary_root/enforcing.stdout" 2>"$temporary_root/enforcing.stderr"; then
    printf '%s\n' 'SELinux readiness unexpectedly passed without an integration-validated policy' >&2
    exit 1
fi
[[ $(<"$temporary_root/enforcing.stderr") == *'has passed Fedora service integration validation'* ]] \
    || { printf '%s\n' 'enforcing SELinux did not explain that policy validation is missing' >&2; exit 1; }

printf '%s\n' 'Fedora SELinux readiness fails closed when state tools are missing or policy validation is absent.'
