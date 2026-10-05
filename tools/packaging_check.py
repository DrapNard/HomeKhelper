#!/usr/bin/env python3
"""Validate security invariants in checked-in service installation templates."""

from __future__ import annotations

import configparser
from pathlib import Path
import plistlib
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def check_systemd() -> None:
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read(ROOT / "packaging/systemd/homekhelperd.service")
    service = parser["Service"]
    expected = {
        "User": "homekhelper",
        "Group": "homekhelper",
        "UMask": "0077",
        "NoNewPrivileges": "yes",
        "CapabilityBoundingSet": "",
        "RemoveIPC": "yes",
        "PrivateDevices": "yes",
        "ProtectSystem": "strict",
        "ProtectHome": "yes",
        "ProtectClock": "yes",
        "ProtectProc": "invisible",
        "RestrictNamespaces": "yes",
        "RestrictRealtime": "yes",
        "SystemCallArchitectures": "native",
        "StateDirectory": "homekhelper",
        "SystemCallFilter": "~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap",
    }
    for key, value in expected.items():
        if service.get(key) != value:
            raise RuntimeError(f"systemd unit must set {key}={value}")
    if "root" in service.get("User", "").lower() or "root" in service.get("Group", "").lower():
        raise RuntimeError("systemd daemon must not run as root")
    if "HOMEKHELPER_DEV_BOOTSTRAP_AUTH" in service.get("Environment", ""):
        raise RuntimeError("systemd unit must not enable development bootstrap authentication")
    if service.get("ExecStartPre") != "+/usr/bin/homekhelper-generation-resolver":
        raise RuntimeError("systemd unit must resolve the generation only in its privileged pre-start")
    if service.get("ExecStart") != "/usr/bin/homekhelper-generation-resolver --execute":
        raise RuntimeError("systemd unit must use the fixed generation resolver executable")


def check_privileged_systemd() -> None:
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read(ROOT / "packaging/systemd/homekhelper-privileged.service")
    service = parser["Service"]
    expected = {
        "User": "root",
        "Group": "homekhelper",
        "UMask": "0007",
        "RuntimeDirectory": "homekhelper",
        "RuntimeDirectoryMode": "0750",
        # The helper starts deliberately reviewed rootful OCI runtimes. runc needs to establish
        # capabilities and namespaces inside the workload; the typed helper protocol remains the
        # host-side authority boundary, so these values must match the documented service unit.
        "NoNewPrivileges": "no",
        "RemoveIPC": "yes",
        "PrivateTmp": "no",
        "PrivateDevices": "yes",
        "ProtectSystem": "no",
        "ProtectHome": "no",
        "ProtectClock": "yes",
        "ProtectControlGroups": "no",
        "ProtectProc": "invisible",
        "ProtectKernelTunables": "no",
        "ProtectHostname": "no",
        "RestrictNamespaces": "no",
        "RestrictRealtime": "yes",
        "SystemCallArchitectures": "native",
        "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        "SystemCallFilter": "~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap",
    }
    for key, value in expected.items():
        if service.get(key) != value:
            raise RuntimeError(f"privileged systemd unit must set {key}={value}")
    command = service.get("ExecStart", "")
    if command != (
        "/usr/bin/homekhelper-privileged serve --socket /run/homekhelper/privileged.sock "
        "--allowed-user homekhelper"
    ):
        raise RuntimeError(
            "privileged systemd unit must start only the fixed helper socket for the daemon account"
        )
    # files.host and the reviewed rootful container adapters need the real host mount namespace;
    # a ReadWritePaths allowlist would not constrain anything while ProtectSystem=no and would
    # misleadingly imply it did. The helper must therefore keep this unset and enforce its typed
    # path validation itself.
    if service.get("ReadWritePaths") not in (None, ""):
        raise RuntimeError("host-files helper must not claim a partial ReadWritePaths sandbox")


def check_webdav_systemd() -> None:
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read(ROOT / "packaging/systemd/homekhelper-webdav.service")
    unit = parser["Unit"]
    service = parser["Service"]
    if unit.get("ConditionPathExists") != "/etc/homekhelper/webdav.json":
        raise RuntimeError("WebDAV sidecar must require its typed configuration file")
    expected = {
        "User": "homekhelper",
        "Group": "homekhelper",
        "UMask": "0077",
        "NoNewPrivileges": "yes",
        "RemoveIPC": "yes",
        "PrivateTmp": "yes",
        "PrivateDevices": "yes",
        "ProtectSystem": "full",
        "ProtectHome": "yes",
        "ProtectClock": "yes",
        "ProtectProc": "invisible",
        "RestrictNamespaces": "yes",
        "RestrictRealtime": "yes",
        "SystemCallArchitectures": "native",
        "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
        "ReadWritePaths": "/var/lib/homekhelper /srv/homekhelper/shares",
        "SystemCallFilter": "~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap",
    }
    for key, value in expected.items():
        if service.get(key) != value:
            raise RuntimeError(f"WebDAV systemd unit must set {key}={value}")
    if "root" in service.get("User", "").lower() or "root" in service.get("Group", "").lower():
        raise RuntimeError("WebDAV sidecar must not run as root")
    if service.get("ExecStart") != (
        "/usr/bin/homekhelper-webdav --config /etc/homekhelper/webdav.json "
        "--managed-share-root /srv/homekhelper/shares "
        "--state-path /var/lib/homekhelper/homekhelper.db --listen 127.0.0.1:9844"
    ):
        raise RuntimeError("WebDAV systemd unit must use the fixed loopback sidecar command")


def check_debian_installer() -> None:
    installer = (ROOT / "packaging/install-debian.sh").read_text()
    required = (
        "set -euo pipefail",
        "--allow-unsupported-filesystem",
        "HomeKhelper managed state requires Btrfs",
        'btrfs subvolume create "$state_directory"',
        "exists but is not a Btrfs subvolume",
        "btrfs-progs is required for a Btrfs installation",
        "--artifacts must be a non-symbolic-link directory",
        "missing executable artifact",
        "systemd-analyze verify",
        "systemctl daemon-reload",
        "homekhelper-generation-resolver",
        "homectl corec",
        "readonly generation_directory='/var/lib/homekhelper-generations'",
        "install --directory --owner root --group root --mode 0755 \"$generation_directory\"",
        "install --directory --owner \"$service_user\" --group \"$service_group\" --mode 0700 \"$state_directory\"",
        "install --directory --owner \"$service_user\" --group \"$service_group\" --mode 0750 \"$share_directory\"",
        "install --directory --owner root --group root --mode 0755 /etc/samba/smb.conf.d /etc/exports.d",
        "systemctl restart homekhelper-privileged.service",
        "systemctl restart homekhelperd.service",
    )
    for expected in required:
        if expected not in installer:
            raise RuntimeError(f"Debian installer is missing required safety invariant: {expected}")
    forbidden = ("rm -rf", "mkfs", "parted", "fdisk", "curl |", "wget |")
    for unsafe in forbidden:
        if unsafe in installer:
            raise RuntimeError(f"Debian installer must not contain destructive command: {unsafe}")


def check_launchd() -> None:
    with (ROOT / "packaging/launchd/org.homekhelper.daemon.plist").open("rb") as source:
        service = plistlib.load(source)
    if service.get("UserName") != "homekhelper":
        raise RuntimeError("launchd daemon must run as the homekhelper account")
    if service.get("Umask") != 0o077:
        raise RuntimeError("launchd daemon must use an owner-private umask")
    if service.get("RunAtLoad") is not True:
        raise RuntimeError("launchd daemon must start on load")
    arguments = service.get("ProgramArguments")
    if arguments != ["/Library/Application Support/HomeKhelper/current-daemon"]:
        raise RuntimeError("launchd daemon must execute only the root-resolved generation link")
    environment = service.get("EnvironmentVariables")
    if not isinstance(environment, dict) or environment.get("HOMEKHELPER_STATE_PATH") != (
        "/Library/Application Support/HomeKhelper/state/homekhelper.db"
    ):
        raise RuntimeError("launchd daemon must use its dedicated state path")
    if environment.get("HOME") != "/Library/Application Support/HomeKhelper/state":
        raise RuntimeError("launchd daemon must use its dedicated private HOME")
    if environment.get("HOMEKHELPER_SECRET_BACKEND") != "encrypted-vault":
        raise RuntimeError("headless launchd service must explicitly select its encrypted vault")
    if environment.get("HOMEKHELPER_GENERATION_ROOT") != (
        "/Library/Application Support/HomeKhelper/generations"
    ):
        raise RuntimeError("launchd daemon must use the managed immutable generation root")
    if "HOMEKHELPER_DEV_BOOTSTRAP_AUTH" in environment:
        raise RuntimeError("launchd unit must not enable development bootstrap authentication")
    with (ROOT / "packaging/launchd/org.homekhelper.generation-resolver.plist").open(
        "rb"
    ) as source:
        resolver = plistlib.load(source)
    if resolver.get("Label") != "org.homekhelper.generation-resolver":
        raise RuntimeError("launchd resolver label is unexpected")
    if resolver.get("UserName") is not None:
        raise RuntimeError("launchd resolver must retain its root-only system authority")
    if resolver.get("RunAtLoad") is not False or resolver.get("KeepAlive") is not False:
        raise RuntimeError("launchd resolver must be an explicit one-shot service")
    if resolver.get("ProgramArguments") != [
        "/usr/local/libexec/homekhelper-generation-resolver",
        "--generation-root",
        "/Library/Application Support/HomeKhelper/generations",
        "--runtime-link",
        "/Library/Application Support/HomeKhelper/current-daemon",
        "--fallback-daemon",
        "/usr/local/libexec/homekhelperd",
    ]:
        raise RuntimeError("launchd resolver arguments must be fixed and reviewed")
    with (ROOT / "packaging/launchd/org.homekhelper.privileged.plist").open("rb") as source:
        helper = plistlib.load(source)
    if helper.get("UserName") is not None or helper.get("ProgramArguments") != [
        "/usr/local/libexec/homekhelper-privileged", "serve", "--socket",
        "/var/run/homekhelper/privileged.sock", "--allowed-user", "homekhelper",
    ]:
        raise RuntimeError("launchd helper must use its fixed root service/socket arguments")
    if environment.get("HOMEKHELPER_PRIVILEGED_SOCKET") != "/var/run/homekhelper/privileged.sock":
        raise RuntimeError("launchd daemon/helper socket paths must agree")


def check_macos_installer() -> None:
    installer = (ROOT / "packaging/install-macos.sh").read_text()
    for expected in (
        "set -euo pipefail", "check_directory", "8#$mode & 0022",
        "legacy state detected", "existing service account and group IDs do not match",
        "no unused service identity ID", "launchctl bootout", "launchctl bootstrap",
        'readonly state_directory="$managed_directory/state"',
        'install -d -o root -g wheel -m 0755 "$binary_directory" "$managed_directory" "$generation_directory"',
        'install -d -o "$service_user" -g "$service_group" -m 0700 "$state_directory"',
        "/usr/bin/plutil -lint", "homekhelper-generation-resolver",
    ):
        if expected not in installer:
            raise RuntimeError(f"macOS installer missing invariant: {expected}")
    for forbidden in ("rm -rf", "diskutil erase", "diskutil delete", "chown -R"):
        if forbidden in installer:
            raise RuntimeError(f"macOS installer contains unsafe command: {forbidden}")


def check_shell_syntax() -> None:
    """Keep checked-in operational scripts parseable before they reach a host."""
    scripts = sorted((ROOT / "packaging").glob("*.sh")) + sorted(
        (ROOT / "tools").glob("*.sh")
    )
    if not scripts:
        raise RuntimeError("expected checked-in operational shell scripts")
    for script in scripts:
        result = subprocess.run(
            ["bash", "-n", str(script)], capture_output=True, text=True, check=False
        )
        if result.returncode:
            raise RuntimeError(
                f"shell syntax validation failed for {script.relative_to(ROOT)}: "
                f"{result.stderr.strip()}"
            )


def main() -> None:
    check_systemd()
    check_privileged_systemd()
    check_webdav_systemd()
    check_debian_installer()
    check_launchd()
    check_macos_installer()
    check_shell_syntax()
    print("packaging templates passed security checks")


if __name__ == "__main__":
    main()
