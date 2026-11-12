#!/usr/bin/env python3
"""Raw WebSocket probe used by the isolated three-node acceptance test.

The structured diagnostic marker is intentionally stable so the VM runner and CI logs can
identify whether a failure happened before the handshake, during negotiation, or while relaying
frames. Authentication material is read from stdin and never included in diagnostics.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import sys
from typing import Any


DIAGNOSTIC_PREFIX = "HOMEKHELPER_WS_DIAGNOSTIC "
MAX_HEADER_BYTES = 64 * 1024
MAX_DIAGNOSTIC_BODY_BYTES = 8 * 1024
DIAGNOSTIC_PATH = Path("/tmp/homekhelper-websocket-probe-diagnostics.jsonl")


def format_diagnostic(stage: str, **details: Any) -> str:
    """Format one bounded, machine-readable probe failure."""
    diagnostic = {"stage": stage, **details}
    return DIAGNOSTIC_PREFIX + json.dumps(
        diagnostic,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )


def parse_diagnostics(output: str) -> list[dict[str, Any]]:
    """Extract structured probe failures from mixed SSH/journal output."""
    parsed = []
    for line in output.splitlines():
        if not line.startswith(DIAGNOSTIC_PREFIX):
            continue
        value = json.loads(line[len(DIAGNOSTIC_PREFIX) :])
        if not isinstance(value, dict) or not isinstance(value.get("stage"), str):
            raise ValueError("WebSocket diagnostic must be an object with a stage")
        parsed.append(value)
    return parsed


def _safe_response_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        name: ("<redacted>" if name in {"set-cookie", "authorization"} else value[:2048])
        for name, value in headers.items()
    }


def _read_exact(connection: ssl.SSLSocket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = connection.recv(size - len(result))
        if not chunk:
            raise AssertionError(f"socket closed after {len(result)} of {size} frame bytes")
        result.extend(chunk)
    return bytes(result)


def _read_response_headers(connection: ssl.SSLSocket) -> tuple[str, dict[str, str]]:
    response = bytearray()
    while b"\r\n\r\n" not in response:
        if len(response) >= MAX_HEADER_BYTES:
            raise AssertionError("WebSocket response headers exceeded the 64 KiB limit")
        chunk = connection.recv(1)
        if not chunk:
            raise AssertionError(
                "socket closed before handshake response headers: "
                + bytes(response).decode("latin-1", "replace")
            )
        response.extend(chunk)

    raw_headers = bytes(response).split(b"\r\n\r\n", 1)[0]
    lines = raw_headers.decode("latin-1").split("\r\n")
    status_line = lines[0]
    pieces = status_line.split(None, 2)
    if len(pieces) < 2 or not pieces[1].isdigit():
        raise AssertionError(f"invalid WebSocket HTTP status line: {status_line!r}")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        if not separator:
            raise AssertionError(f"invalid WebSocket response header: {line!r}")
        headers[name.strip().lower()] = value.strip()
    return status_line, headers


def _read_error_body(connection: ssl.SSLSocket, headers: dict[str, str]) -> str:
    length_value = headers.get("content-length", "0")
    if not length_value.isdigit():
        return "<body omitted: response has no bounded Content-Length>"
    length = min(int(length_value), MAX_DIAGNOSTIC_BODY_BYTES)
    body = bytearray()
    while len(body) < length:
        chunk = connection.recv(length - len(body))
        if not chunk:
            break
        body.extend(chunk)
    suffix = "…" if int(length_value) > len(body) else ""
    return bytes(body).decode("utf-8", "replace") + suffix


def run_probe(expected_status: int, session: str) -> None:
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    request = (
        "GET /api/v1/apps/mesh-open/proxy/socket?source=mesh HTTP/1.1\r\n"
        "Host: 192.168.251.1:9443\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: websocket\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Protocol: hkh-e2e-v1\r\n"
        "Origin: https://192.168.251.1:9443\r\n"
        f"Cookie: homekhelper_session={session}; app_session=visible-to-app\r\n\r\n"
    )
    stage = "connect_and_handshake"
    status: int | None = None
    status_line: str | None = None
    headers: dict[str, str] = {}
    context = ssl.create_default_context(cafile="/etc/homekhelper-three-ca.pem")
    try:
        with socket.create_connection(("192.168.251.1", 9443), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname="192.168.251.1") as connection:
                connection.settimeout(5)
                connection.sendall(request.encode("ascii"))
                status_line, headers = _read_response_headers(connection)
                status = int(status_line.split()[1])
                safe_headers = _safe_response_headers(headers)
                if status != expected_status:
                    raise AssertionError(
                        format_diagnostic(
                            "handshake_status",
                            expected_status=expected_status,
                            actual_status=status,
                            status_line=status_line,
                            response_headers=safe_headers,
                            response_body=_read_error_body(connection, headers),
                        )
                    )

                if expected_status != 101:
                    if status != 403:
                        raise AssertionError(
                            format_diagnostic(
                                "authorization_denial_status",
                                expected_status=403,
                                actual_status=status,
                                status_line=status_line,
                                response_headers=safe_headers,
                            )
                        )
                    return

                stage = "handshake_validation"
                accept = base64.b64encode(
                    hashlib.sha1(
                        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
                    ).digest()
                ).decode("ascii")
                if headers.get("sec-websocket-accept") != accept:
                    raise AssertionError("server returned an invalid Sec-WebSocket-Accept")
                if headers.get("sec-websocket-protocol") != "hkh-e2e-v1":
                    raise AssertionError("server did not negotiate hkh-e2e-v1")

                stage = "frame_relay"
                payload = b"three-node-websocket-echo"
                mask = os.urandom(4)
                masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
                connection.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + masked)
                first, second = _read_exact(connection, 2)
                if not first & 0x80 or first & 0x0F != 1 or second & 0x80:
                    raise AssertionError(
                        f"unexpected server frame header: opcode={first:#04x}, length={second:#04x}"
                    )
                length = second & 0x7F
                if length == 126:
                    length = struct.unpack("!H", _read_exact(connection, 2))[0]
                elif length == 127:
                    length = struct.unpack("!Q", _read_exact(connection, 8))[0]
                if length > MAX_DIAGNOSTIC_BODY_BYTES:
                    raise AssertionError(f"echo frame too large: {length} bytes")
                echoed = _read_exact(connection, length)
                expected_echo = b"node-b|" + payload
                if echoed != expected_echo:
                    raise AssertionError(
                        f"wrong upstream echo: expected {expected_echo!r}, received {echoed!r}"
                    )

                close_mask = os.urandom(4)
                close_payload = struct.pack("!H", 1000)
                masked_close = bytes(
                    byte ^ close_mask[index % 4] for index, byte in enumerate(close_payload)
                )
                connection.sendall(bytes([0x88, 0x80 | len(close_payload)]) + close_mask + masked_close)
    except Exception as error:
        if isinstance(error, AssertionError) and str(error).startswith(DIAGNOSTIC_PREFIX):
            raise
        diagnostic = format_diagnostic(
            stage,
            expected_status=expected_status,
            actual_status=status,
            status_line=status_line,
            response_headers=_safe_response_headers(headers),
            error_type=type(error).__name__,
            error=str(error)[:2048],
        )
        raise AssertionError(diagnostic) from error


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("expected_status", type=int, nargs="?")
    parser.add_argument("--parse-diagnostics", action="store_true")
    args = parser.parse_args()
    if args.parse_diagnostics:
        parsed = parse_diagnostics(sys.stdin.read())
        print(json.dumps(parsed, sort_keys=True))
        return 0
    if args.expected_status is None:
        parser.error("expected_status is required unless --parse-diagnostics is used")
    session = sys.stdin.readline().strip()
    if not session:
        print(format_diagnostic("probe_setup", error="session token was not provided"), file=sys.stderr)
        return 2
    try:
        DIAGNOSTIC_PATH.unlink(missing_ok=True)
        run_probe(args.expected_status, session)
    except AssertionError as error:
        message = str(error)
        if message.startswith(DIAGNOSTIC_PREFIX):
            with DIAGNOSTIC_PATH.open("a", encoding="utf-8") as diagnostics:
                diagnostics.write(message + "\n")
        print(message, file=sys.stderr, flush=True)
        return 1
    print(
        f"cross-node WebSocket returned HTTP {args.expected_status}; "
        f"source ticket {'authorized echo' if args.expected_status == 101 else 'denial'} verified"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
