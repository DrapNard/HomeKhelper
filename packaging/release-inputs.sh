#!/usr/bin/env bash
# Validate source-file type and size before a privileged release installer copies any input.

homekhelper_validate_release_input() {
    local path=$1 label=$2 maximum=$3 size
    [[ -f $path && ! -L $path ]] \
        || { printf 'HomeKhelper release installer: %s must be a regular non-symlink file\n' "$label" >&2; return 1; }
    [[ $maximum =~ ^[0-9]+$ && $maximum != 0* ]] \
        || { printf 'HomeKhelper release installer: invalid internal limit for %s\n' "$label" >&2; return 1; }
    size=$(stat --format '%s' -- "$path") \
        || { printf 'HomeKhelper release installer: cannot determine %s size\n' "$label" >&2; return 1; }
    [[ $size =~ ^[0-9]+$ ]] \
        || { printf 'HomeKhelper release installer: invalid %s size\n' "$label" >&2; return 1; }
    while [[ ${#size} -gt 1 && $size == 0* ]]; do size=${size#0}; done
    local LC_ALL=C
    if [[ ${#size} -gt ${#maximum} ]] \
        || { [[ ${#size} -eq ${#maximum} ]] && [[ $size > $maximum ]]; }; then
        printf 'HomeKhelper release installer: %s exceeds the %s-byte safety limit\n' \
            "$label" "$maximum" >&2
        return 1
    fi
}

homekhelper_validate_release_inputs() {
    (($# == 3)) || { printf '%s\n' 'expected archive, manifest and signature paths' >&2; return 2; }
    homekhelper_validate_release_input "$1" 'release archive' 4294967296 || return
    homekhelper_validate_release_input "$2" 'release manifest' 65536 || return
    homekhelper_validate_release_input "$3" 'release signature' 4096
}

homekhelper_copy_release_input() {
    (($# == 4)) || { printf '%s\n' 'expected source, destination, label and byte limit' >&2; return 2; }
    local source=$1 destination=$2 label=$3 maximum=$4
    homekhelper_validate_release_input "$source" "$label" "$maximum" || return
    [[ ! -e $destination && ! -L $destination ]] \
        || { printf 'HomeKhelper release installer: refusing to replace staged %s\n' "$label" >&2; return 1; }
    # Read at most one byte above the limit. This keeps a concurrently replaced input from
    # consuming unbounded privileged temporary storage between stat and open.
    if ! head -c "$((maximum + 1))" -- "$source" > "$destination"; then
        rm -f -- "$destination"
        return 1
    fi
    if ! homekhelper_validate_release_input "$destination" "$label" "$maximum"; then
        rm -f -- "$destination"
        return 1
    fi
    if ! chmod 0600 -- "$destination"; then
        rm -f -- "$destination"
        return 1
    fi
}

homekhelper_copy_release_inputs() {
    (($# == 6)) || { printf '%s\n' 'expected three source and three destination paths' >&2; return 2; }
    homekhelper_copy_release_input "$1" "$4" 'release archive' 4294967296 || return
    homekhelper_copy_release_input "$2" "$5" 'release manifest' 65536 || return
    homekhelper_copy_release_input "$3" "$6" 'release signature' 4096
}
