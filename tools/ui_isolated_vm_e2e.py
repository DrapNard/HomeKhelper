#!/usr/bin/env python3
"""Run the browser suite against a fresh loopback daemon inside the Debian test VM.

Requires an existing Chromium installation and a candidate daemon binary. Does not
use the installed daemon's database, privileged socket, accounts or container runtime.
"""

import argparse
import json
import os
from pathlib import Path
import runpy
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", required=True, type=Path)
    parser.add_argument("--browser-test", required=True, type=Path)
    args = parser.parse_args()
    daemon = args.daemon.resolve(strict=True)
    browser_test = args.browser_test.resolve(strict=True)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    password = secrets.token_urlsafe(32)
    environment = {
        key: value for key, value in os.environ.items()
        if not key.startswith("HOMEKHELPER_")
    }
    with tempfile.TemporaryDirectory(prefix="homekhelper-ui-isolated-") as temporary:
        root = Path(temporary)
        environment.update(
            HOME=str(root),
            HOMEKHELPER_LISTEN=f"127.0.0.1:{port}",
            HOMEKHELPER_STATE_PATH=str(root / "state.db"),
            HOMEKHELPER_MANAGED_SHARE_ROOT=str(root / "shares"),
        )
        with (root / "daemon.log").open("wb") as log:
            process = subprocess.Popen(
                [str(daemon)], cwd=root, env=environment, stdout=log, stderr=log
            )
            try:
                for _ in range(100):
                    if process.poll() is not None:
                        raise RuntimeError("isolated daemon exited before health")
                    try:
                        with urllib.request.urlopen(base + "/api/v1/health", timeout=1):
                            break
                    except (OSError, urllib.error.URLError):
                        time.sleep(0.1)
                else:
                    raise RuntimeError("isolated daemon did not become healthy")
                request = urllib.request.Request(
                    base + "/api/v1/auth/bootstrap",
                    data=json.dumps({
                        "username": "ui-isolated-admin",
                        "display_name": "Isolated UI Test",
                        "password": password,
                    }).encode(),
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(request, timeout=10) as response:
                    if response.status != 201:
                        raise RuntimeError("isolated administrator bootstrap failed")
                previous = os.environ.copy()
                previous_argv = sys.argv
                try:
                    for key in list(os.environ):
                        if key.startswith("HOMEKHELPER_"):
                            del os.environ[key]
                    os.environ.update(
                        HOMEKHELPER_UI_BASE_URL=base,
                        HOMEKHELPER_UI_USERNAME="ui-isolated-admin",
                        HOMEKHELPER_UI_PASSWORD=password,
                        HOMEKHELPER_UI_BACKUP_ROOT=str(root / "data" / "backups"),
                    )
                    # `runpy` executes the browser script in-process. Do not leak this wrapper's
                    # `--daemon` and `--browser-test` options into the browser script's CLI.
                    sys.argv = [str(browser_test)]
                    runpy.run_path(str(browser_test), run_name="__main__")
                finally:
                    sys.argv = previous_argv
                    os.environ.clear()
                    os.environ.update(previous)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


if __name__ == "__main__":
    main()
