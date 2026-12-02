#!/usr/bin/env python3
"""Crash the real privileged helper during an app-consistent Btrfs snapshot.

Run only inside the disposable Debian 13 QCOW2 guest started by the shell gate. The guest must
already contain a pinned BusyBox or Nginx image and a dedicated Btrfs volume mounted at the default
managed container root. No registry or image downloads are performed.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import uuid


TOKEN_PATTERN = re.compile(r"^[0-9a-f]{20}$")
HELPER_SERVICE = "homekhelper-privileged.service"
HELPER_SOCKET = "/run/homekhelper/privileged.sock"
HELPER_JOURNAL = Path(
    "/var/lib/homekhelper-privileged/container-snapshot-quiescence.json"
)
VOLUME_ROOT = Path("/var/lib/homekhelper-privileged/containers")
CONTAINER_PARENT = VOLUME_ROOT
IMAGE_CANDIDATES = (
    "docker.io/library/busybox:1.36.1",
    "docker.io/library/nginx:1.27.2-alpine",
)
UNIT_DIRECTORY = Path("/etc/systemd/system/homekhelper-privileged.service.d")
REAL_BTRFS = Path("/usr/local/libexec/homekhelper-snapshot-e2e-btrfs-real")
REAL_HELPER = Path("/usr/local/libexec/homekhelper-snapshot-e2e-privileged")


class SnapshotRequestExited(Exception):
    """The helper finished before reaching the instrumented Btrfs snapshot command."""


def command(args: list[str], *, timeout: int = 30) -> str:
    return subprocess.run(
        args,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    ).stdout.strip()


def request_as_helper(request: dict, *, timeout: int = 30) -> dict:
    code = r"""
import json, socket, sys
payload = json.loads(sys.argv[1])
connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
connection.settimeout(125)
connection.connect('/run/homekhelper/privileged.sock')
connection.sendall(json.dumps(payload, separators=(',', ':')).encode())
connection.shutdown(socket.SHUT_WR)
response = bytearray()
while True:
    part = connection.recv(65536)
    if not part:
        break
    response.extend(part)
print(response.decode())
"""
    process = subprocess.run(
        ["runuser", "-u", "homekhelper", "--", sys.executable, "-c", code, json.dumps(request)],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
    response = json.loads(process.stdout)
    if not isinstance(response, dict):
        raise RuntimeError("privileged helper returned a non-object response")
    return response


def start_async_request(request: dict) -> subprocess.Popen[str]:
    code = r"""
import json, socket, sys
connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
connection.settimeout(125)
connection.connect('/run/homekhelper/privileged.sock')
connection.sendall(json.dumps(json.loads(sys.argv[1]), separators=(',', ':')).encode())
connection.shutdown(socket.SHUT_WR)
response = bytearray()
while True:
    part = connection.recv(65536)
    if not part:
        break
    response.extend(part)
print(response.decode())
"""
    return subprocess.Popen(
        ["runuser", "-u", "homekhelper", "--", sys.executable, "-c", code, json.dumps(request)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def helper_pid() -> str:
    value = command(
        ["systemctl", "show", "--property=MainPID", "--value", HELPER_SERVICE]
    )
    if not value.isdigit() or int(value) <= 0:
        raise RuntimeError("privileged helper has no running MainPID")
    return value


def current_runtime_id(container: str) -> str:
    value = command(["podman", "inspect", "--format", "{{.Id}}", container]).lower()
    if not re.fullmatch(r"[a-f0-9]{64}", value):
        raise RuntimeError("Podman did not report a full immutable container ID")
    return value


def response_reports_snapshot_success(output: str) -> bool:
    if not output.strip():
        return False
    try:
        response = json.loads(output)
    except json.JSONDecodeError:
        return False
    return isinstance(response, dict) and "managed_backup_snapshot_created" in response


def running(container: str) -> bool:
    value = command(["podman", "inspect", "--format", "{{.State.Running}}", container])
    if value not in {"true", "false"}:
        raise RuntimeError("Podman returned an invalid running state")
    return value == "true"


def wait_until(description: str, predicate, *, timeout: int = 45) -> None:
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            if predicate():
                return
        except (OSError, subprocess.CalledProcessError, RuntimeError) as error:
            last_error = error
        time.sleep(0.25)
    raise RuntimeError(f"timed out waiting for {description}: {last_error or 'condition false'}")


def assert_guest(token: str, expected_helper_digest: str) -> str:
    if os.geteuid() != 0:
        raise RuntimeError("run this acceptance case as root inside its disposable guest")
    if not TOKEN_PATTERN.fullmatch(token):
        raise RuntimeError("runner token is invalid")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_helper_digest):
        raise RuntimeError("verified candidate helper digest is invalid")
    if os.cpu_count() != 1:
        raise RuntimeError("snapshot recovery acceptance requires exactly one guest vCPU")
    if command(["systemd-detect-virt", "--vm"]) not in {"qemu", "kvm"}:
        raise RuntimeError("refusing to run outside a QEMU/KVM disposable guest")
    os_release = Path("/etc/os-release").read_text(encoding="utf-8")
    if 'ID=debian' not in os_release or 'VERSION_ID="13"' not in os_release:
        raise RuntimeError("this acceptance case requires Debian 13")
    if command(["findmnt", "--noheadings", "--output", "FSTYPE", "--target", str(VOLUME_ROOT)]) != "btrfs":
        raise RuntimeError("managed container root is not on the fixture Btrfs filesystem")
    source = command(["findmnt", "--noheadings", "--output", "SOURCE", "--target", str(VOLUME_ROOT)])
    if not source.startswith("/dev/vdb"):
        raise RuntimeError(f"managed container root is not backed by the dedicated guest /dev/vdb: {source}")
    command(["systemctl", "is-active", "--quiet", HELPER_SERVICE])
    image = None
    for candidate in IMAGE_CANDIDATES:
        result = subprocess.run(
            ["podman", "image", "exists", candidate],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
        if result.returncode == 0:
            image = candidate
            break
    if image is None:
        raise RuntimeError("neither pinned BusyBox nor Nginx test image is already cached")
    if HELPER_JOURNAL.exists() or HELPER_JOURNAL.is_symlink():
        raise RuntimeError("a prior quiescence journal exists; refusing to overwrite it")
    if not Path("/usr/bin/btrfs").is_file() or Path("/usr/bin/btrfs").is_symlink():
        raise RuntimeError("the guest btrfs executable is missing or unsafe")
    if REAL_BTRFS.exists() or REAL_BTRFS.is_symlink() or REAL_HELPER.exists() or REAL_HELPER.is_symlink():
        raise RuntimeError("a prior snapshot acceptance helper or btrfs copy exists")
    return image


def install_candidate_helper(token: str, guest_stage: Path, digest: str) -> Path:
    helper_source = guest_stage / "homekhelper-privileged"
    actual = hashlib.sha256(helper_source.read_bytes()).hexdigest()
    if actual != digest:
        raise RuntimeError("copied privileged helper differs from the verified candidate digest")
    REAL_HELPER.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    shutil.copyfile(helper_source, REAL_HELPER)
    REAL_HELPER.chmod(0o755)
    if UNIT_DIRECTORY.is_symlink():
        raise RuntimeError("unsafe helper service drop-in directory")
    UNIT_DIRECTORY.mkdir(mode=0o755, parents=True, exist_ok=True)
    override = UNIT_DIRECTORY / f"90-snapshot-quiescence-{token}.conf"
    if override.exists() or override.is_symlink():
        raise RuntimeError("refusing a pre-existing candidate-helper override")
    content = (
        "[Service]\n"
        "ExecStart=\n"
        f"ExecStart={REAL_HELPER} serve --socket {HELPER_SOCKET} --allowed-user homekhelper\n"
        "ExecStartPost=\n"
        f"ExecStartPost={REAL_HELPER} restore-startup-state\n"
    )
    override.write_text(content, encoding="ascii")
    override.chmod(0o644)
    command(["systemctl", "daemon-reload"])
    command(["systemctl", "restart", HELPER_SERVICE])
    command(["systemctl", "is-active", "--quiet", HELPER_SERVICE])
    pid = helper_pid()
    if Path(f"/proc/{pid}/exe").resolve() != REAL_HELPER.resolve():
        raise RuntimeError("helper service is not running the candidate binary")
    if hashlib.sha256(Path(f"/proc/{pid}/exe").read_bytes()).hexdigest() != digest:
        raise RuntimeError("running helper executable does not match the verified candidate")
    return override


def install_btrfs_delay_hook(token: str, guest_stage: Path) -> tuple[Path, bytes]:
    marker = guest_stage / "snapshot-command-entered"
    REAL_BTRFS.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    shutil.copy2("/usr/bin/btrfs", REAL_BTRFS)
    wrapper = (
        "#!/bin/sh\n"
        "if [ \"${1-}\" = subvolume ] && [ \"${2-}\" = snapshot ]; then\n"
        f"  /usr/bin/touch -- {marker}\n"
        "  /usr/bin/sleep 90\n"
        "fi\n"
        f"exec {REAL_BTRFS} \"$@\"\n"
    ).encode()
    staged = Path(f"/usr/bin/.btrfs.homekhelper-e2e-{token}")
    staged.write_bytes(wrapper)
    staged.chmod(0o755)
    os.replace(staged, "/usr/bin/btrfs")
    return marker, wrapper


def restore_btrfs(token: str, expected_wrapper: bytes) -> None:
    path = Path("/usr/bin/btrfs")
    if not path.is_file() or path.is_symlink() or path.read_bytes() != expected_wrapper:
        raise RuntimeError("refusing to replace a changed guest btrfs wrapper")
    os.replace(REAL_BTRFS, path)


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: snapshot_quiescence_vm_e2e.py TOKEN HELPER_SHA256", file=sys.stderr)
        return 2
    token, digest = sys.argv[1:]
    guest_stage = Path(f"/var/tmp/homekhelper-snapshot-quiescence-{token}")
    app_id = f"hk-snap-{token[:12]}"
    app_root = CONTAINER_PARENT / app_id
    volume_root = app_root / "data"
    marker = guest_stage / "snapshot-command-entered"
    lease_id = str(uuid.uuid4())
    override = None
    wrapper_content = None
    app_subvolume_created = False
    volume_subvolume_created = False
    container_created = False
    success = False

    try:
        image = assert_guest(token, digest)
        owner = (guest_stage / ".owner").read_text(encoding="ascii").strip()
        if owner != token or guest_stage.is_symlink():
            raise RuntimeError("guest staging owner marker is invalid")
        override = install_candidate_helper(token, guest_stage, digest)

        if CONTAINER_PARENT.is_symlink() or app_root.exists() or app_root.is_symlink():
            raise RuntimeError("managed Btrfs app path is unsafe or already exists")
        if VOLUME_ROOT.is_symlink() or not VOLUME_ROOT.is_dir():
            raise RuntimeError("managed Btrfs container root is unsafe")
        command(["btrfs", "subvolume", "create", str(app_root)])
        app_subvolume_created = True
        command(["btrfs", "subvolume", "create", str(volume_root)])
        volume_subvolume_created = True
        (volume_root / "payload.txt").write_text(f"snapshot source {token}\n", encoding="ascii")

        podman_id = command(
            [
                "podman",
                "create",
                "--name",
                app_id,
                "--network",
                "none",
                # The cached Nginx fallback declares SIGQUIT as its stop signal, while the
                # minimal test process handles TERM. Pin this fixture to TERM so either cached
                # image can demonstrate a graceful stop rather than an artificial force kill.
                "--stop-signal",
                "SIGTERM",
                "--mount",
                f"type=bind,src={volume_root},dst=/data",
                image,
                "sh",
                "-c",
                "child=; stop() { [ -z \"$child\" ] || kill \"$child\" 2>/dev/null || true; "
                "[ -z \"$child\" ] || wait \"$child\" 2>/dev/null || true; exit 0; }; "
                "trap stop TERM INT; while :; do sleep 3600 & child=$!; wait \"$child\"; child=; done",
            ]
        )
        if not re.fullmatch(r"[a-fA-F0-9]{64}", podman_id):
            raise RuntimeError("Podman did not return an immutable fixture container ID")
        container_created = True
        command(["podman", "start", app_id])
        runtime_id = current_runtime_id(app_id)
        if runtime_id != podman_id.lower() or not running(app_id):
            raise RuntimeError("Podman fixture did not start with the expected full runtime ID")

        marker, wrapper_content = install_btrfs_delay_hook(token, guest_stage)
        request = {
            "create_managed_backup_snapshot": {
                "lease_id": lease_id,
                "source": {
                    "storage_root_id": "default",
                    "app_id": app_id,
                    "volume_id": "data",
                    "quiesce_runtime": "podman",
                },
            }
        }
        helper_before = helper_pid()
        request_process = start_async_request(request)

        def journal_at_snapshot_boundary() -> bool:
            if request_process.poll() is not None:
                output, error = request_process.communicate()
                raise SnapshotRequestExited(
                    "helper returned before Btrfs snapshot: "
                    f"exit={request_process.returncode}, stdout={output.strip()!r}, "
                    f"stderr={error.strip()!r}"
                )
            if not marker.exists():
                return False
            if running(app_id):
                return False
            if not HELPER_JOURNAL.is_file() or HELPER_JOURNAL.is_symlink():
                raise RuntimeError("Btrfs snapshot started without a durable quiescence journal")
            metadata = HELPER_JOURNAL.stat()
            if metadata.st_uid != 0 or metadata.st_mode & 0o077:
                raise RuntimeError("quiescence journal is not root-owned and private")
            journal = json.loads(HELPER_JOURNAL.read_text(encoding="utf-8"))
            return (
                journal.get("runtime") == "podman"
                and journal.get("container") == app_id
                and str(journal.get("runtime_id", "")).lower() == runtime_id
            )

        try:
            # The helper allows Podman up to 130 seconds for graceful stop. Do not let the
            # acceptance harness kill the VM before that bounded operation can finish.
            wait_until(
                "stopped exact workload and durable journal at Btrfs snapshot command",
                journal_at_snapshot_boundary,
                timeout=145,
            )
        except RuntimeError as error:
            try:
                workload_running = running(app_id)
            except Exception as state_error:  # noqa: BLE001 - include diagnostic state on failure
                workload_running = f"unavailable: {state_error}"
            journal_state = "missing"
            if HELPER_JOURNAL.is_file() and not HELPER_JOURNAL.is_symlink():
                journal_state = HELPER_JOURNAL.read_text(encoding="utf-8")[:2048]
            raise RuntimeError(
                f"{error}; request_running={request_process.poll() is None}, "
                f"snapshot_marker={marker.exists()}, workload_running={workload_running}, "
                f"journal={journal_state!r}"
            ) from error
        journal = json.loads(HELPER_JOURNAL.read_text(encoding="utf-8"))
        if (journal.get("runtime_id", "").lower()) != runtime_id:
            raise RuntimeError("durable journal runtime ID differs from the original Podman ID")
        command(
            [
                "systemctl",
                "kill",
                "--kill-whom=all",
                "--signal=SIGKILL",
                HELPER_SERVICE,
            ]
        )
        wait_until(
            "systemd restart and exact-ID workload recovery",
            lambda: (
                helper_pid() != helper_before
                and command(["systemctl", "is-active", HELPER_SERVICE]) == "active"
                and current_runtime_id(app_id) == runtime_id
                and running(app_id)
                and not HELPER_JOURNAL.exists()
            ),
        )
        request_output, request_error = request_process.communicate(timeout=15)
        if response_reports_snapshot_success(request_output):
            raise RuntimeError("the in-flight snapshot unexpectedly reported success after helper SIGKILL")
        if runtime_id != current_runtime_id(app_id) or not running(app_id):
            raise RuntimeError("recovery changed or failed to start the original Podman workload")

        restore_btrfs(token, wrapper_content)
        wrapper_content = None
        success_response = request_as_helper(request)
        created = success_response.get("managed_backup_snapshot_created", {}).get("lease")
        if not isinstance(created, dict) or created.get("lease_id") != lease_id:
            raise RuntimeError(f"retry did not create the original Btrfs snapshot lease: {success_response!r}")
        snapshot_path = Path(created.get("snapshot_path", ""))
        expected_snapshot_root = VOLUME_ROOT / ".homekhelper-backup-snapshots"
        if snapshot_path.parent != expected_snapshot_root or snapshot_path.name != lease_id:
            raise RuntimeError("helper returned a snapshot outside the managed Btrfs backup root")
        if command(["btrfs", "property", "get", str(snapshot_path), "ro"]).split("=")[-1] != "true":
            raise RuntimeError("successful Btrfs retry did not produce a read-only snapshot")
        payload = command(["runuser", "-u", "homekhelper", "--", "cat", str(snapshot_path / "payload.txt")])
        if payload != f"snapshot source {token}":
            raise RuntimeError("read-only snapshot did not preserve the original payload")

        released = request_as_helper(
            {"release_managed_backup_snapshot": {"lease_id": lease_id}}
        )
        if released.get("managed_backup_snapshot_released") != {
            "lease_id": lease_id,
            "already_released": False,
        }:
            raise RuntimeError(f"snapshot lease cleanup failed: {released!r}")
        if snapshot_path.exists() or HELPER_JOURNAL.exists():
            raise RuntimeError("snapshot release or quiescence journal cleanup left state behind")
        success = True
        print(
            "Snapshot helper SIGKILL recovery passed: durable journal matched the exact Podman ID, "
            "systemd restarted the helper, original ID returned running, then the same lease retried "
            "on Btrfs and produced a read-only snapshot."
        )
        return 0
    finally:
        if wrapper_content is not None:
            try:
                restore_btrfs(token, wrapper_content)
            except Exception as error:  # noqa: BLE001 - preserve the main failure details
                print(f"warning: could not restore the disposable guest btrfs wrapper: {error}", file=sys.stderr)
        if success:
            if container_created:
                if current_runtime_id(app_id) != runtime_id:
                    raise RuntimeError("refusing to clean up a replacement Podman container")
                command(["podman", "rm", "--force", app_id])
            if volume_subvolume_created and volume_root.exists():
                command(["btrfs", "subvolume", "delete", str(volume_root)])
            if app_subvolume_created and app_root.exists():
                command(["btrfs", "subvolume", "delete", str(app_root)])
            if override is not None and override.is_file() and not override.is_symlink():
                override.unlink()
                command(["systemctl", "daemon-reload"])
                command(["systemctl", "restart", HELPER_SERVICE])
            if REAL_HELPER.exists() and not REAL_HELPER.is_symlink():
                REAL_HELPER.unlink()
            if REAL_BTRFS.exists() and not REAL_BTRFS.is_symlink():
                REAL_BTRFS.unlink()
        else:
            print(
                f"Failure artifacts retained in the disposable guest at {guest_stage}; "
                f"workload={app_id}, runtime_id={locals().get('runtime_id', 'unavailable')}, "
                f"journal={HELPER_JOURNAL}",
                file=sys.stderr,
            )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001 - acceptance runner reports concise guest diagnostics
        print(f"Snapshot quiescence VM E2E failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
