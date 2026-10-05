#!/usr/bin/env python3
"""Exercise only a fresh role-less managed volume in an already enrolled APFS container.

Run as root on the dedicated macOS test host. The helper must be installed and the
container UUID must already be present in its administrator-owned registry.
"""

import argparse
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import uuid


def inventory():
    plist = subprocess.run(
        ["/usr/sbin/diskutil", "apfs", "list", "-plist"],
        check=True,
        capture_output=True,
        timeout=30,
    ).stdout
    return json.loads(
        subprocess.run(
            ["/usr/bin/plutil", "-convert", "json", "-o", "-", "-"],
            input=plist,
            check=True,
            capture_output=True,
            timeout=10,
        ).stdout
    )


def protected_volumes(live):
    return {
        (volume["APFSVolumeUUID"], volume["Name"], tuple(volume["Roles"]))
        for container in live["Containers"]
        for volume in container["Volumes"]
        if volume["Roles"]
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", required=True, type=uuid.UUID)
    args = parser.parse_args()
    if sys.platform != "darwin" or os.geteuid() != 0:
        parser.error("run as root on the dedicated macOS test host")
    helper = "/usr/local/libexec/homekhelper-privileged"
    workload = str(uuid.uuid4())
    before = inventory()
    mount = Path("/Library/Application Support/HomeKhelper/apfs") / workload

    def request(action, *, expect_rejected=False, **fields):
        result = subprocess.run(
            [helper, "apply"],
            input=json.dumps(
                {"manage_apfs_volume": {"command": {"action": action, "id": workload, **fields}}}
            ).encode(),
            capture_output=True,
            timeout=140,
        )
        if expect_rejected:
            assert result.returncode != 0, "unsafe APFS request unexpectedly succeeded"
            return None
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace"))
        volume = json.loads(result.stdout)
        assert volume["id"] == workload
        assert volume["mount_path"] == str(mount)
        return volume

    created = False
    try:
        request(
            "create",
            container=str(uuid.uuid4()),
            quota_bytes=128 * 1024 * 1024,
            reserve_bytes=0,
            expect_rejected=True,
        )
        volume = request(
            "create",
            container=str(args.container),
            quota_bytes=128 * 1024 * 1024,
            reserve_bytes=0,
        )
        created = True
        actual = [
            candidate
            for container in inventory()["Containers"]
            for candidate in container["Volumes"]
            if candidate["APFSVolumeUUID"].lower() == volume["volume_uuid"].lower()
        ]
        assert len(actual) == 1
        assert actual[0]["Name"] == f"hkh-{workload}"
        assert actual[0]["Roles"] == []
        assert actual[0]["CapacityQuota"] == 128 * 1024 * 1024
        assert actual[0]["CapacityReserve"] == 0
        request("mount")
        target = mount / "roundtrip.txt"
        assert mount.resolve() == mount
        account = pwd.getpwnam("homekhelper")
        metadata = mount.stat()
        assert metadata.st_uid == account.pw_uid
        assert metadata.st_gid == account.pw_gid
        assert stat.S_IMODE(metadata.st_mode) == 0o700
        assert mount.parent.stat().st_uid == 0
        assert not (stat.S_IMODE(mount.parent.stat().st_mode) & 0o022)
        subprocess.run(
            [
                "/usr/bin/sudo", "-n", "-u", "homekhelper", "/usr/bin/python3", "-I", "-c",
                "import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
                "data=b'homekhelper-managed-apfs-roundtrip\\n'; "
                "p.write_bytes(data); assert p.read_bytes()==data",
                str(target),
            ],
            check=True,
            timeout=10,
        )
        # APFS ownership must actually be enabled: chmod alone is insufficient on a noowners
        # volume. An unrelated account must not be able to read the service-owned directory.
        subprocess.run(
            [
                "/usr/bin/sudo", "-n", "-u", "nobody", "/usr/bin/python3", "-I", "-c",
                "import pathlib,sys\n"
                "try: pathlib.Path(sys.argv[1]).read_bytes()\n"
                "except PermissionError: sys.exit(0)\n"
                "sys.exit(1)",
                str(target),
            ],
            check=True,
            timeout=10,
        )
        request("delete", confirmation=f"delete-apfs:{workload}", expect_rejected=True)
        request("delete", confirmation="delete-apfs:wrong-id", expect_rejected=True)
        request("unmount")
        request("delete", confirmation=f"delete-apfs:{workload}")
        created = False
        after = inventory()
        assert protected_volumes(before) == protected_volumes(after)
        assert not any(
            candidate["APFSVolumeUUID"].lower() == volume["volume_uuid"].lower()
            for container in after["Containers"]
            for candidate in container["Volumes"]
        )
        print("Managed APFS create/quota/mount/write/read/unmount/delete passed.")
        print("Service UID write/read passed with mode0700; unrelated account read denied.")
        print("Foreign-container and mounted-volume deletion rejected; protected volumes unchanged.")
    finally:
        if created:
            # A failed mount request may have mounted before its final ownership check failed.
            # Typed unmount is idempotent and only applies to our recorded fresh workload.
            request("unmount")
            request("delete", confirmation=f"delete-apfs:{workload}")


if __name__ == "__main__":
    main()
