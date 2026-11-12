#!/usr/bin/env python3
"""Opt-in real Apps/Compose -> Apple Container -> APFS test on the dedicated Mac.

Requires Apple Container initialized in homekhelper's user launchd domain and a
root-enrolled APFS container. The temporary daemon runs as homekhelper, with its
own database and loopback API. The root asuser wrapper is test preparation, not
the production runtime launch architecture.
"""

import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid


def serve(root, daemon, container_home):
    root = Path(root)
    root.mkdir(mode=0o700, parents=True)
    environment = {"HOME": container_home, "PATH": "/usr/bin:/bin",
        "HOMEKHELPER_LISTEN": "127.0.0.1:19310", "HOMEKHELPER_STATE_PATH": str(root / "state.db"),
        "HOMEKHELPER_MANAGED_SHARE_ROOT": str(root / "shares"),
        "HOMEKHELPER_PRIVILEGED_SOCKET": "/var/run/homekhelper/privileged.sock",
        "HOMEKHELPER_SECRET_BACKEND": "encrypted-vault", "HOMEKHELPER_APPLE_CONTAINER_RUNTIME": "true"}
    with (root / "daemon.log").open("wb") as log:
        child = subprocess.Popen([daemon], cwd=root, env=environment, stdout=log, stderr=log)
        try:
            sys.stdin.buffer.read()
        finally:
            child.terminate()
            child.wait(timeout=10)


def run(args):
    if os.environ.get("HOMEKHELPER_RUN_APPLE_APFS_E2E") != "1":
        raise SystemExit("set HOMEKHELPER_RUN_APPLE_APFS_E2E=1 for the dedicated test Mac")
    ssh = ["ssh", "-o", "BatchMode=yes", args.mac_host]
    test_id = secrets.token_hex(6)
    root = "/tmp/homekhelper-apple-apfs-test/api-" + test_id
    volume_id = str(uuid.uuid4())
    container_id = "hkh-apfs-" + test_id + "-web"
    subprocess.run(["scp", "-q", str(Path(__file__).resolve()), args.mac_host + ":/tmp/hkh-apple-apfs-fixture.py"], check=True)
    subprocess.run(ssh + ["chmod 644 /tmp/hkh-apple-apfs-fixture.py"], check=True)
    command = shlex.join(["sudo", "-n", "launchctl", "asuser", "499", "sudo", "-n", "-u", "homekhelper",
                         "python3", "/tmp/hkh-apple-apfs-fixture.py", "serve", root, args.daemon,
                         args.container_home])
    process = subprocess.Popen(ssh[:-1] + ["-o", "ExitOnForwardFailure=yes", "-L",
        "127.0.0.1:19312:127.0.0.1:19310", ssh[-1], command], stdin=subprocess.PIPE)
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    headers = {"Content-Type": "application/json"}
    allocated = False
    workload = False
    network = None

    def request(route, body, expected=200):
        try:
            with opener.open(urllib.request.Request("http://127.0.0.1:19312" + route,
                None if body is None else json.dumps(body).encode(), headers), timeout=60) as response:
                assert response.status == expected, response.status
                return json.load(response)
        except urllib.error.HTTPError as error:
            if error.code == expected:
                return None
            raise RuntimeError(f"{route}: HTTP {error.code}: {error.read().decode()}") from None

    def operation(plugin, name, body, expected=200):
        return request(f"/api/v1/plugins/{plugin}/operations/{name}", body, expected)

    try:
        for _ in range(30):
            if process.poll() is not None:
                raise RuntimeError("temporary daemon launcher exited")
            try:
                assert request("/api/v1/health", None)["status"] == "ok"
                break
            except urllib.error.URLError:
                time.sleep(1)
        else:
            raise RuntimeError("temporary daemon did not become healthy")
        password = secrets.token_urlsafe(24)
        request(
            "/api/v1/auth/bootstrap",
            {"username": "apfs-test", "display_name": "APFS test", "password": password},
            expected=201,
        )
        headers["x-csrf-token"] = request("/api/v1/auth/login", {"username": "apfs-test", "password": password})["csrf_token"]
        document = (f"services:\n  web:\n    image: {args.image}\n    volumes: [data:/data]\nvolumes:\n  data:\n"
                    f"    x-homekhelper:\n      apfs:\n        id: {volume_id}\n        container: {args.apfs_container}\n"
                    "        quota_bytes: 134217728\n        reserve_bytes: 0\n")
        entries = operation("apps.core", "import_compose", {"runtime": "apple_container", "prefix": "hkh-apfs-" + test_id, "document": document})
        assert entries[0]["package"]["deployment"]["volumes"][0]["apfs"]["id"] == volume_id
        deployment = {"id": container_id, "image": args.image, **entries[0]["package"]["deployment"]}
        network = deployment["networks"][0]["name"]
        operation("containers.apple", "ensure_network", {"id": network})
        # No fresh step-up means no APFS allocation is authorized, even for an administrator.
        operation("containers.apple", "create", deployment, expected=403)
        headers["x-homekhelper-host-access-token"] = request("/api/v1/auth/host-access-token/challenge", {"password": password})["token"]
        operation("containers.apple", "create", deployment)
        allocated = workload = True
        operation("containers.apple", "start", {"id": container_id})
        execute = shlex.join(["sudo", "-n", "launchctl", "asuser", "499", "sudo", "-n", "-u", "homekhelper",
            "env", "HOME=" + args.container_home, "/usr/local/bin/container", "exec", container_id,
            "sh", "-c", "printf homekhelper-apfs-container-ok > /data/verification; cat /data/verification"])
        result = subprocess.check_output(ssh + [execute], text=True)
        assert result.strip() == "homekhelper-apfs-container-ok", result
        source = "/Library/Application Support/HomeKhelper/apfs/" + volume_id + "/verification"
        host_read = shlex.join(["sudo", "-n", "-u", "homekhelper", "cat", source])
        assert subprocess.check_output(ssh + [host_read], text=True) == "homekhelper-apfs-container-ok"
        print("PASS: Compose import, step-up denial, typed APFS create/mount, Apple Container guest/host file roundtrip", flush=True)
        operation("containers.apple", "stop", {"id": container_id})
        operation("containers.apple", "remove", {"id": container_id})
        workload = False
        assert subprocess.check_output(ssh + [host_read], text=True) == "homekhelper-apfs-container-ok"
        print("PASS: workload removal preserves dedicated APFS data", flush=True)
    except BaseException:
        # The daemon log is isolated under this test root. Print it before the mandatory cleanup
        # so a launch-domain failure is diagnosable without retaining secret-bearing fixture data.
        diagnostic = subprocess.run(
            ssh + [shlex.join(["sudo", "-n", "cat", root + "/daemon.log"])],
            capture_output=True,
            text=True,
        )
        if diagnostic.stdout:
            print("isolated Apple/APFS daemon log:\n" + diagnostic.stdout, file=sys.stderr)
        raise
    finally:
        try:
            if workload:
                operation("containers.apple", "stop", {"id": container_id})
                operation("containers.apple", "remove", {"id": container_id})
            if network:
                operation("containers.apple", "remove_network", {"id": network})
            if allocated:
                operation("storage.apfs", "unmount", {"id": volume_id})
                operation("storage.apfs", "delete", {"id": volume_id, "confirmation": "delete-apfs:" + volume_id})
                print("PASS: only newly created test APFS volume unmounted/deleted", flush=True)
        finally:
            process.stdin.close()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=15)
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)
            # This fresh fixture root contains only the isolated API database/logs/vault.
            assert root.startswith("/tmp/homekhelper-apple-apfs-test/api-")
            subprocess.run(ssh + [shlex.join(["sudo", "-n", "rm", "-rf", "--", root])], check=True)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "serve":
        serve(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--mac-host", default="codex-mac")
        parser.add_argument("--daemon", default="/tmp/homekhelper-macos-deploy/target/release/homekhelperd")
        parser.add_argument("--apfs-container", required=True, type=lambda value: str(uuid.UUID(value)))
        parser.add_argument("--image", required=True)
        parser.add_argument(
            "--container-home",
            default="/Library/Application Support/HomeKhelper/state",
            help="existing HomeKhelper service HOME where Apple Container's user daemon runs",
        )
        run(parser.parse_args())
