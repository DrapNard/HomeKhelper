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
printf '%s\n' 'not-used-before-btrfs-preflight' > "$temporary_directory/release.pub.pem"

if PATH="$temporary_directory/bin:$PATH" "$root_directory/packaging/bootstrap-debian.sh" \
    --archive-url https://releases.example.net/HomeKhelper/v1.0.0/homekhelper-v1.0.0-linux-x86_64.tar \
    --public-key "$temporary_directory/release.pub.pem" \
    --key-id release-2026 \
    --fingerprint 0000000000000000000000000000000000000000000000000000000000000000 \
    > "$temporary_directory/output" 2>&1; then
    printf '%s\n' 'expected non-Btrfs bootstrap rejection' >&2
    exit 1
fi
# shellcheck source=/dev/null
source /etc/os-release
if [[ ${ID:-} == debian ]]; then
    grep --fixed-strings --quiet 'requires Btrfs on /var/lib' "$temporary_directory/output" \
        || { cat "$temporary_directory/output" >&2; exit 1; }
else
    grep --fixed-strings --quiet 'supports Debian only' "$temporary_directory/output" \
        || { cat "$temporary_directory/output" >&2; exit 1; }
fi
[[ ! -e $temporary_directory/apt-was-called ]] \
    || { printf '%s\n' 'bootstrap attempted package installation before filesystem preflight' >&2; exit 1; }

if "$root_directory/packaging/bootstrap-debian.sh" \
    --archive-url http://releases.example.net/release.tar \
    --public-key "$temporary_directory/release.pub.pem" \
    --key-id release-2026 \
    --fingerprint 0000000000000000000000000000000000000000000000000000000000000000 \
    > "$temporary_directory/invalid-url" 2>&1; then
    printf '%s\n' 'expected insecure release URL rejection' >&2
    exit 1
fi
grep --fixed-strings --quiet 'archive URL must be HTTPS' "$temporary_directory/invalid-url"

"$root_directory/packaging/bootstrap-debian.sh" --help \
    | grep --fixed-strings --quiet -- '--fingerprint SHA256'
printf '%s\n' 'Debian bootstrap preflight tests passed.'
