#!/usr/bin/env python3
"""Validate that a removable ext4 mount propagates from PID 1 to HomeKhelper."""

from __future__ import annotations

import sys


def _unescape_mount_field(value: str) -> str:
    return (
        value.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def _findmnt_entries(output: str, target: str) -> list[tuple[str, str, str]]:
    entries = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[0] == target:
            entries.append((fields[1], fields[2], fields[3]))
    if not entries:
        raise ValueError(f"findmnt did not report an exact mount at {target}")
    for source, filesystem, propagation in entries:
        if filesystem != "ext4" or propagation != "shared":
            raise ValueError(
                f"PID 1 mount at {target} is {filesystem}/{propagation}, expected ext4/shared"
            )
        if not source.startswith("/dev/"):
            raise ValueError(f"PID 1 mount at {target} has unexpected source {source}")
    if len({source for source, _, _ in entries}) != 1:
        raise ValueError(f"PID 1 reports conflicting sources for {target}")
    return entries


def _mountinfo_entries(output: str, target: str) -> list[tuple[str, str, list[str]]]:
    entries = []
    for line in output.splitlines():
        fields = line.split()
        try:
            separator = fields.index("-")
        except ValueError:
            continue
        if len(fields) <= separator + 2 or len(fields) < 7:
            continue
        if _unescape_mount_field(fields[4]) == target:
            entries.append((fields[separator + 1], fields[separator + 2], fields[6:separator]))
    if not entries:
        raise ValueError(f"mountinfo has no exact entry at {target}")
    return entries


def _propagation_ids(entries: list[tuple[str, str, list[str]]], field: str, target: str) -> set[str]:
    identifiers = set()
    for filesystem, source, optional_fields in entries:
        if filesystem != "ext4" or not source.startswith("/dev/"):
            raise ValueError(f"mountinfo at {target} has unexpected {filesystem}/{source}")
        values = [item.partition(":")[2] for item in optional_fields if item.startswith(f"{field}:")]
        if len(values) != 1 or not values[0]:
            raise ValueError(f"mountinfo at {target} lacks a unique {field}: propagation id")
        identifiers.add(values[0])
    return identifiers


def validate_mount_propagation(
    target: str,
    findmnt_output: str,
    host_mountinfo: str,
    daemon_mountinfo: str,
) -> str:
    """Require exact ext4 mount records and matching shared/master propagation IDs."""
    findmnt_entries = _findmnt_entries(findmnt_output, target)
    host_entries = _mountinfo_entries(host_mountinfo, target)
    daemon_entries = _mountinfo_entries(daemon_mountinfo, target)

    findmnt_sources = {source for source, _, _ in findmnt_entries}
    host_sources = {source for _, source, _ in host_entries}
    daemon_sources = {source for _, source, _ in daemon_entries}
    if len(host_sources) != 1 or host_sources != findmnt_sources or host_sources != daemon_sources:
        raise ValueError(f"mount sources disagree between findmnt, PID 1, and daemon at {target}")

    host_shared = _propagation_ids(host_entries, "shared", target)
    daemon_master = _propagation_ids(daemon_entries, "master", target)
    if len(host_shared) != 1 or daemon_master != host_shared:
        raise ValueError(
            f"mount propagation mismatch at {target}: PID 1 shared={sorted(host_shared)}, "
            f"daemon master={sorted(daemon_master)}"
        )
    return next(iter(host_shared))


def main() -> int:
    if len(sys.argv) != 5:
        print("usage: backup_removable_mount_parser.py TARGET FINDMNT MOUNTINFO_PID1 MOUNTINFO_DAEMON", file=sys.stderr)
        return 2
    try:
        propagation_id = validate_mount_propagation(
            sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
        )
    except ValueError as error:
        print(f"Removable mount propagation validation failed: {error}", file=sys.stderr)
        return 1
    print(
        f"Removable mount validated: exact ext4 source shared:{propagation_id} "
        f"→ master:{propagation_id}",
        file=sys.stderr,
    )
    print(propagation_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
