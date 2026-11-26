#!/usr/bin/env bash
set -Eeuo pipefail

readonly repository_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-fedora-installer.XXXXXXXX")
trap 'rm -rf -- "$temporary_root"' EXIT

readonly package_root="$temporary_root/packaging"
readonly wrapper="$package_root/install-fedora.sh"
readonly shared_installer="$package_root/install-debian.sh"
readonly ostree_marker="$temporary_root/run/ostree-booted"
readonly os_release="$temporary_root/os-release"
readonly received_arguments="$temporary_root/received-arguments"

mkdir -p -- "$package_root" "$(dirname -- "$ostree_marker")"
cat > "$os_release" <<'EOF'
ID=fedora
VERSION_ID=45
EOF

sed \
    -e "s|/etc/os-release|$os_release|g" \
    -e "s|/run/ostree-booted|$ostree_marker|g" \
    "$repository_root/packaging/install-fedora.sh" > "$wrapper"
chmod 0755 "$wrapper"

cat > "$shared_installer" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$HOMEKHELPER_TEST_RECEIVED_ARGUMENTS"
EOF
chmod 0755 "$shared_installer"

touch "$ostree_marker"
if HOMEKHELPER_TEST_RECEIVED_ARGUMENTS="$received_arguments" \
    "$wrapper" --artifacts "$temporary_root/artifacts" \
    >"$temporary_root/ostree.stdout" 2>"$temporary_root/ostree.stderr"; then
    printf '%s\n' 'Fedora Atomic/OSTree install was not refused' >&2
    exit 1
fi
grep -Fq 'Fedora Atomic/OSTree systems are not supported' "$temporary_root/ostree.stderr" \
    || { printf '%s\n' 'Fedora Atomic/OSTree refusal did not explain the unsupported deployment model' >&2; exit 1; }
[[ ! -e $received_arguments ]] \
    || { printf '%s\n' 'shared mutable installer was invoked on an OSTree host' >&2; exit 1; }

rm -- "$ostree_marker"
HOMEKHELPER_TEST_RECEIVED_ARGUMENTS="$received_arguments" \
    "$wrapper" --artifacts "$temporary_root/artifacts" --enable
printf '%s\n' '--artifacts' "$temporary_root/artifacts" '--enable' > "$temporary_root/expected-arguments"
cmp --silent -- "$temporary_root/expected-arguments" "$received_arguments" \
    || { printf '%s\n' 'supported Fedora install arguments were not preserved' >&2; exit 1; }

printf '%s\n' 'Fedora installer refuses OSTree before mutable install and preserves normal Fedora arguments.'
