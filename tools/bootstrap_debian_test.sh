#!/usr/bin/env bash
set -Eeuo pipefail

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly temporary_directory=$(mktemp -d "${TMPDIR:-/var/tmp}/homekhelper-bootstrap-test.XXXXXXXX")
trap 'rm -rf -- "$temporary_directory"' EXIT
mkdir -- "$temporary_directory/bin"
cat > "$temporary_directory/bin/findmnt" <<'SH'
#!/usr/bin/env bash
printf '%s\n' ext4
SH
cat > "$temporary_directory/bin/apt-get" <<SH
#!/usr/bin/env bash
touch '$temporary_directory/apt-was-called'
exit 99
SH
chmod 0755 "$temporary_directory/bin/findmnt" "$temporary_directory/bin/apt-get"
if PATH="$temporary_directory/bin:$PATH" "$root_directory/packaging/bootstrap-debian.sh" \
    --version 1.0.0 \
    > "$temporary_directory/output" 2>&1; then
    printf '%s\n' 'expected non-Btrfs bootstrap rejection' >&2
    exit 1
fi
# shellcheck source=/dev/null
source /etc/os-release
case "${ID:-}" in
    debian|fedora|arch)
        grep --fixed-strings --quiet 'requires Btrfs on /var/lib' "$temporary_directory/output" \
            || { cat "$temporary_directory/output" >&2; exit 1; }
        ;;
    *)
        grep --fixed-strings --quiet 'supported distributions: Debian 13, Fedora, Arch Linux' \
            "$temporary_directory/output" \
            || { cat "$temporary_directory/output" >&2; exit 1; }
        ;;
esac
[[ ! -e $temporary_directory/apt-was-called ]] \
    || { printf '%s\n' 'bootstrap attempted package installation before filesystem preflight' >&2; exit 1; }

if "$root_directory/packaging/bootstrap-debian.sh" --version '../latest' \
    > "$temporary_directory/invalid-version" 2>&1; then
    printf '%s\n' 'expected invalid release version rejection' >&2
    exit 1
fi
grep --fixed-strings --quiet 'Usage: sudo packaging/bootstrap-linux.sh' "$temporary_directory/invalid-version"

"$root_directory/packaging/bootstrap-linux.sh" --help \
    | grep --fixed-strings --quiet -- '--version VERSION'
printf '%s\n' 'Debian bootstrap preflight tests passed.'
