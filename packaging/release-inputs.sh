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

homekhelper_require_release_tools() {
    local requirement command_name package
    local -a requirements=(
        'python3:python3'
        'openssl:openssl'
        'sha256sum:coreutils'
        'stat:coreutils'
        'tar:tar'
    )
    for requirement in "${requirements[@]}"; do
        command_name=${requirement%%:*}
        package=${requirement#*:}
        command -v "$command_name" >/dev/null 2>&1 || {
            printf 'HomeKhelper release installer: required command %s is missing (install Debian package %s)\n' \
                "$command_name" "$package" >&2
            return 1
        }
    done
}

homekhelper_copy_release_input() {
    (($# == 4)) || { printf '%s\n' 'expected source, destination, label and byte limit' >&2; return 2; }
    local source=$1 destination=$2 label=$3 maximum=$4
    [[ $maximum =~ ^[0-9]+$ && $maximum != 0* ]] \
        || { printf 'HomeKhelper release installer: invalid internal limit for %s\n' "$label" >&2; return 1; }
    [[ ! -e $destination && ! -L $destination ]] \
        || { printf 'HomeKhelper release installer: refusing to replace staged %s\n' "$label" >&2; return 1; }
    # Open and pin the source descriptor with O_NOFOLLOW, then check that descriptor with fstat.
    # A separate test followed by `head path` has a TOCTOU race: the caller can replace the
    # pathname with a FIFO or symlink after validation, making a privileged installer block or
    # read a different file. This copy reads at most one byte over the bound.
    python3 - "$source" "$destination" "$maximum" <<'PY'
import os
import stat
import sys

source, destination, limit_text = sys.argv[1:]
limit = int(limit_text)
source_fd = None
destination_fd = None
destination_created = False
try:
    source_fd = os.open(source, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    source_stat = os.fstat(source_fd)
    if not stat.S_ISREG(source_stat.st_mode) or source_stat.st_size > limit:
        raise ValueError("invalid source")
    destination_fd = os.open(
        destination,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        0o600,
    )
    destination_created = True
    copied = 0
    while copied <= limit:
        block = os.read(source_fd, min(1024 * 1024, limit + 1 - copied))
        if not block:
            break
        copied += len(block)
        if copied > limit:
            raise ValueError("source grew beyond limit")
        view = memoryview(block)
        while view:
            written = os.write(destination_fd, view)
            view = view[written:]
    os.fsync(destination_fd)
except Exception:
    if destination_fd is not None:
        os.close(destination_fd)
        destination_fd = None
    if destination_created:
        try:
            os.unlink(destination)
        except FileNotFoundError:
            pass
    raise SystemExit(1)
finally:
    if source_fd is not None:
        os.close(source_fd)
    if destination_fd is not None:
        os.close(destination_fd)
PY
}

homekhelper_copy_release_inputs() {
    (($# == 6)) || { printf '%s\n' 'expected three source and three destination paths' >&2; return 2; }
    homekhelper_copy_release_input "$1" "$4" 'release archive' 4294967296 || return
    homekhelper_copy_release_input "$2" "$5" 'release manifest' 65536 || return
    homekhelper_copy_release_input "$3" "$6" 'release signature' 4096
}
