#!/usr/bin/env bash
set -Eeuo pipefail

readonly repository_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly readiness_script="$repository_root/packaging/fedora-selinux-readiness.sh"
readonly policy_source="$repository_root/packaging/selinux/homekhelper.te"
readonly policy_installer="$repository_root/packaging/homekhelper-selinux.sh"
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

readonly expected_nnp_rules=$(cat <<'EOF'
allow init_t homekhelperd_resolver_t:process2 nnp_transition;
allow homekhelperd_resolver_t homekhelperd_t:process2 nnp_transition;
allow init_t homekhelper_privileged_t:process2 nnp_transition;
EOF
)
actual_nnp_rules=$(sed -n '/^allow .*:process2 nnp_transition;$/p' "$policy_source")
[[ $actual_nnp_rules == "$expected_nnp_rules" ]] \
    || { printf '%s\n' 'SELinux policy must contain exactly the three Fedora-tested NNP transitions' >&2; exit 1; }
grep -Eq '^[[:space:]]*class process2 nnp_transition;$' "$policy_source" \
    || { printf '%s\n' 'SELinux policy does not require process2:nnp_transition explicitly' >&2; exit 1; }
grep -Fqx "readonly enforcing_integration_validated='false'" "$policy_installer" \
    || { printf '%s\n' 'SELinux installer activation guard must remain disabled until the full suite passes' >&2; exit 1; }

printf '%s\n' 'Fedora SELinux readiness and the exact NNP transition guard pass static checks.'
