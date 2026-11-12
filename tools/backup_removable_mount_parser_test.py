#!/usr/bin/env python3
"""Focused parser tests for duplicate mount entries emitted by shared namespaces."""

from __future__ import annotations

import unittest

from backup_removable_mount_parser import validate_mount_propagation


TARGET = "/mnt/homekhelper/storage/removable-e2e-fixture"
FINDMNT = f"{TARGET} /dev/sda ext4 shared\n{TARGET} /dev/sda ext4 shared\n"
HOST_MOUNTINFO = (
    f"264 47 8:0 / {TARGET} rw,nosuid,nodev,noexec,relatime shared:197 - ext4 /dev/sda rw\n"
    f"265 29 8:0 / {TARGET} rw,nosuid,nodev,noexec,relatime shared:197 - ext4 /dev/sda rw\n"
)
DAEMON_MOUNTINFO = (
    f"266 307 8:0 / {TARGET} rw,nosuid,nodev,noexec,relatime master:197 - ext4 /dev/sda rw\n"
    f"273 282 8:0 / {TARGET} rw,nosuid,nodev,noexec,relatime master:197 - ext4 /dev/sda rw\n"
)


class RemovableMountParserTests(unittest.TestCase):
    def test_accepts_duplicate_exact_mounts_with_matching_propagation(self) -> None:
        self.assertEqual(
            validate_mount_propagation(TARGET, FINDMNT, HOST_MOUNTINFO, DAEMON_MOUNTINFO),
            "197",
        )

    def test_rejects_parent_mount_fallback(self) -> None:
        parent = "/mnt/homekhelper/storage"
        output = f"{parent} /dev/vda1 ext4 shared\n"
        with self.assertRaisesRegex(ValueError, "exact mount"):
            validate_mount_propagation(TARGET, output, HOST_MOUNTINFO, DAEMON_MOUNTINFO)

    def test_rejects_mismatched_daemon_master_group(self) -> None:
        daemon = DAEMON_MOUNTINFO.replace("master:197", "master:198")
        with self.assertRaisesRegex(ValueError, "propagation mismatch"):
            validate_mount_propagation(TARGET, FINDMNT, HOST_MOUNTINFO, daemon)

    def test_rejects_wrong_filesystem(self) -> None:
        output = FINDMNT.replace("ext4", "xfs")
        with self.assertRaisesRegex(ValueError, "expected ext4/shared"):
            validate_mount_propagation(TARGET, output, HOST_MOUNTINFO, DAEMON_MOUNTINFO)

    def test_rejects_source_mismatch(self) -> None:
        daemon = DAEMON_MOUNTINFO.replace("/dev/sda", "/dev/sdb")
        with self.assertRaisesRegex(ValueError, "sources disagree"):
            validate_mount_propagation(TARGET, FINDMNT, HOST_MOUNTINFO, daemon)


if __name__ == "__main__":
    unittest.main()
