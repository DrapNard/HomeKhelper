#!/usr/bin/env python3
"""Exercise a real daemon invocation through the systemd-activated component worker."""
from __future__ import annotations

import base64
import http.cookiejar
import json
import socket
import urllib.error
import urllib.request
from pathlib import Path


BASE_URL = "http://127.0.0.1:9080"
SOCKET_PATH = Path("/run/homekhelper/wasm-component.sock")
COMPONENT_PATH = Path("/tmp/homekhelper-wasm-systemd-e2e/component.wasm")


def http_request(opener, path: str, body: dict, csrf: str | None = None):
    headers = {"Content-Type": "application/json"}
    if csrf:
        headers["X-CSRF-Token"] = csrf
    request = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=json.dumps(body, separators=(",", ":")).encode(),
        headers=headers,
        method="POST",
    )
    return opener.open(request, timeout=10)


def worker_request(component: bytes, capabilities: list[int]) -> dict:
    return {
        "component_base64": base64.b64encode(component).decode("ascii"),
        "input": {},
        "fuel": 100_000,
        "max_memory_bytes": 64 * 1024,
        "max_tables": 1,
        "max_table_elements": 10_000,
        "max_instances": 1,
        "max_component_handles": 1_024,
        "max_hostcall_fuel": 64 * 1024,
        "capabilities": capabilities,
    }


def send_worker_request(request: dict) -> dict:
    stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stream.settimeout(10)
    try:
        stream.connect(str(SOCKET_PATH))
        stream.sendall(json.dumps(request, separators=(",", ":")).encode() + b"\n")
        response = bytearray()
        while not response.endswith(b"\n"):
            chunk = stream.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
            if len(response) > 70 * 1024:
                raise RuntimeError("worker response exceeded its bounded frame")
    finally:
        stream.close()
    if not response.endswith(b"\n"):
        raise RuntimeError("worker did not return a complete response frame")
    return json.loads(response)


def main() -> None:
    cookies = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies))
    password = "wasm-systemd-e2e-password"
    try:
        with http_request(
            opener,
            "/api/v1/auth/bootstrap",
            {
                "username": "wasm-e2e-admin",
                "display_name": "WASM systemd E2E",
                "password": password,
            },
        ) as response:
            if response.status != 201:
                raise RuntimeError(f"administrator bootstrap returned HTTP {response.status}")
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"administrator bootstrap failed: HTTP {error.code}") from error

    with http_request(
        opener,
        "/api/v1/auth/login",
        {"username": "wasm-e2e-admin", "password": password},
    ) as response:
        session = json.load(response)
    csrf = session["csrf_token"]
    component = COMPONENT_PATH.read_bytes()

    # This HTTP call exercises the installed daemon, its plugin registry, Unix socket client,
    # systemd socket activation, worker process, Wasmtime component linker, and WIT run export.
    with http_request(
        opener,
        "/api/v1/plugins/e2e.component/operations/run",
        {},
        csrf,
    ) as response:
        result = json.load(response)
    if result.get("component_tree", {}).get("title") != "systemd-worker-ok":
        raise RuntimeError(f"daemon returned an unexpected component result: {result!r}")

    # The daemon-side ABI limit rejects oversized operation input before it is sent to Wasmtime.
    try:
        http_request(
            opener,
            "/api/v1/plugins/e2e.component/operations/run",
            {"payload": "x" * (64 * 1024)},
            csrf,
        )
    except urllib.error.HTTPError as error:
        details = json.loads(error.read())
        if error.code != 400 or "byte limit" not in details.get("error", ""):
            raise RuntimeError(
                f"daemon did not reject oversized component input as expected: {error.code}, {details!r}"
            ) from error
    else:
        raise RuntimeError("daemon accepted component input larger than 64 KiB")

    # The same activated worker rejects a forged future capability identifier at its IPC edge.
    denied = send_worker_request(worker_request(component, [99]))
    if denied.get("result") is not None or "limits are invalid" not in denied.get("error", ""):
        raise RuntimeError(f"worker accepted an unknown capability: {denied!r}")

    oversized_memory = worker_request(component, [])
    oversized_memory["max_memory_bytes"] = 256 * 1024 * 1024 + 1
    # Send the second boundary check through a new systemd-activated socket connection.
    stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stream.settimeout(10)
    try:
        stream.connect(str(SOCKET_PATH))
        stream.sendall(json.dumps(oversized_memory, separators=(",", ":")).encode() + b"\n")
        response = bytearray()
        while not response.endswith(b"\n"):
            chunk = stream.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
    finally:
        stream.close()
    denied_memory = json.loads(response)
    if denied_memory.get("result") is not None or "limits are invalid" not in denied_memory.get("error", ""):
        raise RuntimeError(f"worker accepted memory above its configured ceiling: {denied_memory!r}")

    with http_request(
        opener,
        "/api/v1/plugins/e2e.component/operations/run",
        {},
        csrf,
    ) as response:
        if json.load(response).get("component_tree", {}).get("title") != "systemd-worker-ok":
            raise RuntimeError("worker did not recover after rejecting invalid IPC requests")

    print(
        "systemd component E2E passed: daemon/WIT result, oversized input, unknown capability, "
        "memory ceiling, and worker reuse"
    )


if __name__ == "__main__":
    main()
