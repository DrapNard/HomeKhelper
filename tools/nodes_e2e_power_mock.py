#!/usr/bin/env python3
"""Disposable-VM-only typed power-provider fixture for the Nodes multi-VM gate.

This process implements only the privileged Power request/response shape. It records an accepted
request and returns PowerScheduled; it has no command execution or host-power implementation.
"""

from __future__ import annotations

import grp
import json
import os
import socket

SOCKET_PATH = "/run/homekhelper/nodes-e2e-power.sock"
LOG_PATH = "/var/lib/homekhelper/nodes-e2e-power-mock.jsonl"
MAX_REQUEST_BYTES = 4096


def handle(connection: socket.socket) -> None:
    request_bytes = bytearray()
    while chunk := connection.recv(1024):
        request_bytes.extend(chunk)
        if len(request_bytes) > MAX_REQUEST_BYTES:
            raise ValueError("request exceeds fixture limit")

    request = json.loads(request_bytes)
    if set(request) != {"power"} or not isinstance(request["power"], dict):
        raise ValueError("fixture accepts only the typed power request")
    power = request["power"]
    action = power.get("action")
    confirmation = power.get("confirmation")
    expected_confirmation = {
        "reboot": "REBOOT THIS HOST",
        "poweroff": "POWER OFF THIS HOST",
    }.get(action)
    if expected_confirmation is None or confirmation != expected_confirmation:
        raise ValueError("mock power action or confirmation is invalid")

    with open(LOG_PATH, "a", encoding="utf-8") as audit_file:
        audit_file.write(
            json.dumps(
                {
                    "action": action,
                    "confirmation": confirmation,
                    "provider": "nodes-e2e-mock",
                },
                sort_keys=True,
            )
            + "\n"
        )
    response = json.dumps({"power_scheduled": {"action": action}}).encode("utf-8")
    connection.sendall(response)


def main() -> None:
    os.makedirs(os.path.dirname(SOCKET_PATH), mode=0o750, exist_ok=True)
    os.makedirs(os.path.dirname(LOG_PATH), mode=0o750, exist_ok=True)
    with open(LOG_PATH, "w", encoding="utf-8"):
        pass
    try:
        os.unlink(SOCKET_PATH)
    except FileNotFoundError:
        pass

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(SOCKET_PATH)
    os.chown(SOCKET_PATH, 0, grp.getgrnam("homekhelper").gr_gid)
    os.chmod(SOCKET_PATH, 0o660)
    server.listen(4)
    try:
        while True:
            connection, _ = server.accept()
            with connection:
                try:
                    handle(connection)
                except (ValueError, json.JSONDecodeError, OSError) as error:
                    response = json.dumps({"rejected": {"message": str(error)}}).encode()
                    connection.sendall(response)
    finally:
        server.close()
        try:
            os.unlink(SOCKET_PATH)
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    main()
