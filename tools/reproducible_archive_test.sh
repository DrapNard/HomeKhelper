#!/usr/bin/env bash
set -euo pipefail

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly archive_tool="$root_directory/tools/reproducible_archive.sh"
readonly temporary_directory=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-archive-test.XXXXXXXX")
trap 'rm -rf -- "$temporary_directory"' EXIT

mkdir -p "$temporary_directory/first/package/nested" "$temporary_directory/second/package/nested"
printf 'same payload\n' > "$temporary_directory/first/package/nested/data.txt"
printf 'same payload\n' > "$temporary_directory/second/package/nested/data.txt"
chmod 0600 "$temporary_directory/first/package/nested/data.txt"
chmod 0644 "$temporary_directory/second/package/nested/data.txt"
chmod 0700 "$temporary_directory/first/package"
chmod 0755 "$temporary_directory/second/package"
touch -d '2001-01-01 00:00:00 UTC' "$temporary_directory/first/package/nested/data.txt"
touch -d '2025-01-01 00:00:00 UTC' "$temporary_directory/second/package/nested/data.txt"

"$archive_tool" "$temporary_directory/first" "$temporary_directory/first.tar" package
"$archive_tool" "$temporary_directory/second" "$temporary_directory/second.tar" package
cmp --silent "$temporary_directory/first.tar" "$temporary_directory/second.tar"
tar -tf "$temporary_directory/first.tar" | grep -Fxq 'package/nested/data.txt'

ln -s data.txt "$temporary_directory/first/package/nested/unsafe-link"
if "$archive_tool" "$temporary_directory/first" "$temporary_directory/rejected.tar" package; then
    printf '%s\n' 'archive packer accepted a nested symlink' >&2
    exit 1
fi
[[ ! -e $temporary_directory/rejected.tar ]]
if "$archive_tool" "$temporary_directory/second" "$temporary_directory/traversal.tar" ../second; then
    printf '%s\n' 'archive packer accepted a parent traversal path' >&2
    exit 1
fi
[[ ! -e $temporary_directory/traversal.tar ]]

# Do not let a path component redirect an otherwise regular member outside the source tree.
mkdir -p "$temporary_directory/outside/subdir"
printf 'outside payload\n' > "$temporary_directory/outside/subdir/data.txt"
ln -s "$temporary_directory/outside" "$temporary_directory/first/package/linked"
if "$archive_tool" "$temporary_directory/first" "$temporary_directory/symlink-parent.tar" \
    package/linked/subdir; then
    printf '%s\n' 'archive packer followed an intermediate symlink outside its source root' >&2
    exit 1
fi
[[ ! -e $temporary_directory/symlink-parent.tar ]]
rm -- "$temporary_directory/first/package/linked"

if "$archive_tool" "$temporary_directory/second" "$temporary_directory/duplicate.tar" \
    package package; then
    printf '%s\n' 'archive packer accepted a duplicate top-level entry' >&2
    exit 1
fi
[[ ! -e $temporary_directory/duplicate.tar ]]

printf '%s\n' 'reproducible archive metadata and member ordering passed'
