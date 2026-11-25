#!/usr/bin/env python3
"""Exercise staged Compose recovery across a real daemon restart in the disposable Debian VM.

The fixture uses two uniquely named Podman containers, a preloaded local image, no network, and
no volumes. A staged journal records their original runtime IDs before the containers are renamed
to Compose rollback names. The daemon must restore both containers after a service restart.
"""

from __future__ import annotations

import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request


BASE_URL = "http://127.0.0.1:9080"
GATE = os.environ.get("HOMEKHELPER_RUN_COMPOSE_STARTUP_RECOVERY_VM_E2E")
TOKEN = secrets.token_hex(5)
STACK_ID = f"compose-recovery-{TOKEN}"
FIXTURES = {
    f"{STACK_ID}-web": f"hk-rb-{TOKEN}-web",
    f"{STACK_ID}-worker": f"hk-rb-{TOKEN}-worker",
}
STAGE = Path(f"/var/tmp/homekhelper-compose-startup-recovery-{TOKEN}")
OVERRIDE_DIRECTORY = Path("/etc/systemd/system/homekhelperd.service.d")
OVERRIDE = OVERRIDE_DIRECTORY / f"99-compose-startup-recovery-{TOKEN}.conf"
OVERRIDE_CONTENT = (
    "[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\n"
).encode()
RUNTIME_ID = re.compile(r"^[a-fA-F0-9]{64}$")


def command(args: list[str], *, timeout: int = 60) -> str:
    return subprocess.run(
        args,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    ).stdout.strip()


def assert_guest() -> None:
    if GATE != "1":
        raise RuntimeError("explicit HOMEKHELPER_RUN_COMPOSE_STARTUP_RECOVERY_VM_E2E=1 is required")
    if os.geteuid() != 0:
        raise RuntimeError("run this acceptance case as root inside the disposable Debian guest")
    virt = command(["systemd-detect-virt", "--vm"])
    if virt not in {"qemu", "kvm"}:
        raise RuntimeError(f"refusing to test outside a disposable QEMU/KVM guest: {virt}")
    os_release = Path("/etc/os-release").read_text(encoding="utf-8")
    if 'ID=debian' not in os_release or 'VERSION_ID="13"' not in os_release:
        raise RuntimeError("this acceptance case requires Debian 13")
    if STAGE.exists() or STAGE.is_symlink() or OVERRIDE.exists() or OVERRIDE.is_symlink():
        raise RuntimeError("refusing an existing test staging or systemd override path")
    if not command(["systemctl", "is-active", "homekhelperd.service"]):
        raise RuntimeError("homekhelperd.service is not active")
    if shutil.which("podman") is None:
        raise RuntimeError("Podman is not installed in the guest")


class Api:
    def __init__(self) -> None:
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )
        self.csrf = ""

    def request(self, path: str, payload: dict | None = None) -> tuple[int, object]:
        data = None if payload is None else json.dumps(payload).encode()
        headers = {}
        if payload is not None:
            headers["content-type"] = "application/json"
        if self.csrf and path != "/api/v1/auth/login":
            headers["x-csrf-token"] = self.csrf
        request = urllib.request.Request(BASE_URL + path, data=data, headers=headers)
        try:
            with self.opener.open(request, timeout=15) as response:
                body = response.read()
                return response.status, json.loads(body) if body else None
        except urllib.error.HTTPError as error:
            body = error.read()
            try:
                decoded = json.loads(body) if body else None
            except json.JSONDecodeError:
                decoded = body.decode("utf-8", errors="replace")
            return error.code, decoded

    def post(self, path: str, payload: dict) -> object:
        status, body = self.request(path, payload)
        if status < 200 or status >= 300:
            raise RuntimeError(f"POST {path} returned HTTP {status}: {body}")
        return body

    def plugin(self, plugin: str, operation: str, payload: dict) -> object:
        return self.post(f"/api/v1/plugins/{plugin}/operations/{operation}", payload)

    def setup_admin(self, password: str) -> None:
        credentials = {"username": "integration-admin", "password": password}
        status, body = self.request("/api/v1/auth/login", credentials)
        if status == 401:
            bootstrap = {**credentials, "display_name": "Disposable Compose Recovery E2E"}
            status, body = self.request("/api/v1/auth/bootstrap", bootstrap)
            if status == 400:
                subprocess.run(
                    [
                        "/usr/bin/homectl",
                        "recovery",
                        "reset-password",
                        "integration-admin",
                        "--state-path",
                        "/var/lib/homekhelper/homekhelper.db",
                        "--i-understand-this-resets-local-access",
                    ],
                    input=password.encode(),
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
                status, body = self.request("/api/v1/auth/login", credentials)
            elif status == 201:
                status, body = self.request("/api/v1/auth/login", credentials)
        if status != 200 or not isinstance(body, dict):
            raise RuntimeError(f"integration-admin login/bootstrap failed: HTTP {status}: {body}")
        csrf = body.get("csrf_token")
        if not isinstance(csrf, str) or not csrf:
            raise RuntimeError("login response did not contain a CSRF token")
        self.csrf = csrf


def require_preloaded_image() -> str:
    image = "docker.io/library/busybox:1.36.1"
    command(["podman", "image", "inspect", image])
    digest = command(
        ["podman", "image", "inspect", "--format", "{{index .RepoDigests 0}}", image]
    )
    if "@sha256:" not in digest:
        raise RuntimeError(f"test image has no immutable local digest: {image}")
    return digest


def runtime_id(name: str) -> str:
    value = command(["podman", "inspect", "--format", "{{.Id}}", name])
    if not RUNTIME_ID.fullmatch(value):
        raise RuntimeError(f"Podman returned an invalid container ID for {name}")
    return value.lower()


def wait_for_daemon(api: Api, previous_pid: str | None = None) -> str:
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            status, health = api.request("/api/v1/health")
            pid = command(
                ["systemctl", "show", "--property", "MainPID", "--value", "homekhelperd.service"]
            )
            if (
                status == 200
                and isinstance(health, dict)
                and health.get("status") == "ok"
                and pid.isdigit()
                and int(pid) > 0
                and pid != previous_pid
            ):
                return pid
        except (OSError, subprocess.CalledProcessError, urllib.error.URLError):
            pass
        time.sleep(1)
    raise RuntimeError("HomeKhelper API did not become healthy under a new daemon PID")


def wait_for_recovery(api: Api, journal_id: str, fixture_ids: dict[str, str]) -> None:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        fixtures_restored = True
        for name, backup_name in FIXTURES.items():
            try:
                current_id = runtime_id(name)
                running = command(
                    ["podman", "inspect", "--format", "{{.State.Running}}", name]
                )
            except subprocess.CalledProcessError:
                fixtures_restored = False
                break
            backup_exists = subprocess.run(
                ["podman", "inspect", backup_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode == 0
            if current_id != fixture_ids[name] or running != "true" or backup_exists:
                fixtures_restored = False
                break
        if fixtures_restored:
            try:
                visible = api.plugin("apps.core", "list_compose_migrations", {})
                if isinstance(visible, list) and all(
                    row.get("id") != journal_id for row in visible
                ):
                    return
            except RuntimeError:
                pass
        time.sleep(1)
    raise RuntimeError(
        "startup recovery did not restore both exact container IDs and finish the journal"
    )


def main() -> int:
    if GATE != "1":
        print("Set HOMEKHELPER_RUN_COMPOSE_STARTUP_RECOVERY_VM_E2E=1 to opt in.", file=sys.stderr)
        return 2

    stage_created = False
    override_directory_created = False
    override_created = False
    journal_created = False
    success = False
    fixture_ids: dict[str, str] = {}
    api = Api()
    try:
        assert_guest()
        STAGE.mkdir(mode=0o700)
        stage_created = True
        password = os.environ.get("HOMEKHELPER_E2E_PASSWORD", "")
        if not password:
            raise RuntimeError("HOMEKHELPER_E2E_PASSWORD is required")
        api.setup_admin(password)
        image = require_preloaded_image()
        plugins = api.request("/api/v1/plugins")
        if plugins[0] != 200 or "containers.podman" not in json.dumps(plugins[1]):
            raise RuntimeError("Podman plugin is unavailable in the installed candidate")

        if OVERRIDE_DIRECTORY.is_symlink():
            raise RuntimeError("unsafe HomeKhelper systemd drop-in directory")
        if not OVERRIDE_DIRECTORY.exists():
            OVERRIDE_DIRECTORY.mkdir(mode=0o755, parents=True)
            override_directory_created = True
        if not OVERRIDE_DIRECTORY.is_dir():
            raise RuntimeError("unsafe HomeKhelper systemd drop-in directory")
        with OVERRIDE.open("xb") as stream:
            stream.write(OVERRIDE_CONTENT)
        OVERRIDE.chmod(0o644)
        override_created = True
        command(["systemctl", "daemon-reload"])
        command(["systemctl", "restart", "homekhelperd.service"])
        command(["systemctl", "is-active", "--quiet", "homekhelperd.service"])
        wait_for_daemon(api)
        api.csrf = ""
        api.setup_admin(password)
        api.plugin("containers.podman", "list", {})

        print(f"Creating isolated Compose recovery fixtures for stack {STACK_ID}.")
        for name, backup_name in FIXTURES.items():
            if subprocess.run(
                ["podman", "inspect", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            ).returncode == 0:
                raise RuntimeError(f"refusing pre-existing uniquely named fixture: {name}")
            if subprocess.run(
                ["podman", "inspect", backup_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode == 0:
                raise RuntimeError(f"refusing pre-existing rollback fixture: {backup_name}")
            command(["podman", "create", "--name", name, "--network", "none", image, "sleep", "3600"])
            fixture_ids[name] = runtime_id(name)
            command(["podman", "start", name])
            if command(["podman", "inspect", "--format", "{{.State.Running}}", name]) != "true":
                raise RuntimeError(f"fixture did not start: {name}")
            command(["podman", "stop", name])
            command(["podman", "rename", name, backup_name])

        journal = api.plugin(
            "apps.core",
            "begin_compose_migration",
            {"stack_id": STACK_ID, "runtime": "podman"},
        )
        if not isinstance(journal, dict) or not isinstance(journal.get("id"), str):
            raise RuntimeError("Apps did not return a durable Compose journal ID")
        journal_created = True
        recovery = {
            "private_backups": [
                {
                    "id": name,
                    "backup_id": backup_name,
                    "runtime_id": fixture_ids[name],
                    "was_running": True,
                    "stopped": True,
                    "renamed": True,
                }
                for name, backup_name in FIXTURES.items()
            ],
            "private_copy_attempts": [],
            "private_copy_receipts": [],
            "shared_copy_attempts": [],
            "shared_copy_receipts": [],
            "stopped_consumers": [],
        }
        staged = api.plugin(
            "apps.core",
            "checkpoint_compose_migration",
            {
                "id": journal["id"],
                "expected_revision": journal["revision"],
                "phase": "staging",
                "recovery": recovery,
            },
        )
        if staged.get("phase") != "staging" or staged.get("revision") != journal["revision"] + 1:
            raise RuntimeError("Compose staging journal was not durably checkpointed")

        previous_pid = command(
            ["systemctl", "show", "--property", "MainPID", "--value", "homekhelperd.service"]
        )
        helper_pid = command(
            ["systemctl", "show", "--property", "MainPID", "--value", "homekhelper-privileged.service"]
        )
        if not previous_pid.isdigit() or int(previous_pid) <= 0:
            raise RuntimeError("homekhelperd.service has no live MainPID before crash injection")
        command(["systemctl", "is-active", "--quiet", "homekhelper-privileged.service"])
        print("Sending SIGKILL only to homekhelperd's main process; the privileged helper remains active.")
        api.csrf = ""
        command(
            [
                "systemctl",
                "kill",
                "--kill-whom=main",
                "--signal=SIGKILL",
                "homekhelperd.service",
            ]
        )
        new_pid = wait_for_daemon(api, previous_pid)
        if new_pid == previous_pid:
            raise RuntimeError("systemd did not replace the crashed daemon process")
        command(["systemctl", "is-active", "--quiet", "homekhelperd.service"])
        command(["systemctl", "is-active", "--quiet", "homekhelper-privileged.service"])
        if command(
            ["systemctl", "show", "--property", "MainPID", "--value", "homekhelper-privileged.service"]
        ) != helper_pid:
            raise RuntimeError("the privileged helper changed during the daemon-only crash test")
        api.csrf = ""
        api.setup_admin(password)

        wait_for_recovery(api, journal["id"], fixture_ids)
        wait_for_daemon(api)
        success = True
        print(
            "Compose startup recovery passed: systemd replaced the daemon PID; "
            "the helper stayed active; both original Podman IDs are running; journal is terminal."
        )
        return 0
    except Exception as error:  # noqa: BLE001 - print the stage failure for the VM acceptance log
        print(f"Compose startup recovery failed: {error}", file=sys.stderr)
        return 1
    finally:
        if success:
            for name, expected_id in fixture_ids.items():
                try:
                    if runtime_id(name) == expected_id:
                        command(["podman", "rm", "--force", name])
                except (subprocess.CalledProcessError, RuntimeError):
                    print(f"warning: could not safely remove recovered test fixture {name}", file=sys.stderr)
        elif fixture_ids:
            print(
                "Failure artifacts preserved for review: "
                + ", ".join(f"{name}={value}" for name, value in fixture_ids.items())
                + ("; Compose journal retained" if journal_created else ""),
                file=sys.stderr,
            )

        if override_created:
            try:
                if OVERRIDE.is_file() and not OVERRIDE.is_symlink() and OVERRIDE.read_bytes() == OVERRIDE_CONTENT:
                    OVERRIDE.unlink()
                    command(["systemctl", "daemon-reload"])
                    command(["systemctl", "restart", "homekhelperd.service"])
                    wait_for_daemon(api)
                else:
                    print(f"warning: preserving changed systemd override {OVERRIDE}", file=sys.stderr)
            except Exception as error:  # noqa: BLE001 - never hide the primary test failure
                print(f"warning: could not restore systemd test override: {error}", file=sys.stderr)
        if override_directory_created:
            try:
                OVERRIDE_DIRECTORY.rmdir()
            except OSError:
                pass
        if stage_created:
            try:
                STAGE.rmdir()
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
