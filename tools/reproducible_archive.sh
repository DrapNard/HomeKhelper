#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'usage: %s SOURCE_DIRECTORY OUTPUT_TAR RELATIVE_PATH...\n' "$0" >&2
    exit 2
}

[[ $# -ge 3 ]] || usage
readonly source_directory=$1
readonly output_tar=$2
shift 2
readonly entries=("$@")

[[ -d $source_directory && ! -L $source_directory ]] || {
    printf 'archive source must be a real directory: %s\n' "$source_directory" >&2
    exit 1
}
[[ ! -e $output_tar ]] || {
    printf 'refusing to replace an existing archive: %s\n' "$output_tar" >&2
    exit 1
}
readonly source_root=$(cd -- "$source_directory" && pwd -P)
declare -A seen_entries=()
for entry in "${entries[@]}"; do
    [[ -n $entry && $entry != /* ]] || {
        printf 'archive entry must be a relative path without parent traversal: %s\n' "$entry" >&2
        exit 1
    }
    IFS=/ read -r -a components <<< "$entry"
    candidate=$source_root
    for component in "${components[@]}"; do
        [[ $component =~ ^[A-Za-z0-9._@+-]+$ && $component != . && $component != .. ]] || {
            printf 'archive entry must be a normalized relative path: %s\n' "$entry" >&2
            exit 1
        }
        candidate="$candidate/$component"
        [[ ! -L $candidate ]] || {
            printf 'archive entry path may not traverse a symlink: %s\n' "$entry" >&2
            exit 1
        }
    done
    [[ -z ${seen_entries[$entry]+x} ]] || {
        printf 'archive entries must be unique: %s\n' "$entry" >&2
        exit 1
    }
    seen_entries[$entry]=1
    [[ -e $candidate && ! -L $candidate ]] || {
        printf 'archive entry must exist and may not be a symlink: %s\n' "$entry" >&2
        exit 1
    }
    if find "$candidate" -type l -print -quit | grep -q .; then
        printf 'archive entry tree cannot contain symlinks: %s\n' "$entry" >&2
        exit 1
    fi
    if find "$candidate" ! \( -type f -o -type d \) -print -quit | grep -q .; then
        printf 'archive entry tree may contain only files and directories: %s\n' "$entry" >&2
        exit 1
    fi
done

readonly output_parent=$(dirname -- "$output_tar")
readonly temporary_archive=$(mktemp "$output_parent/.homekhelper-archive.XXXXXXXX")
trap 'rm -f -- "$temporary_archive"' EXIT

tar --sort=name \
    --format=gnu \
    --mtime='@0' \
    --owner=0 \
    --group=0 \
    --numeric-owner \
    --mode='u+rwX,go+rX,go-w,u-s,g-s,o-t' \
    -cf "$temporary_archive" \
    -C "$source_root" \
    -- "${entries[@]}"

ln -- "$temporary_archive" "$output_tar"
