#!/usr/bin/env python3
"""Prove flattened CDP auto-attach observes exact iframe and worker WebSockets."""

from __future__ import annotations

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time

from ui_browser_vm_e2e import (
    DevTools,
    WEBSOCKET_CLOSE_MONITOR_SCRIPT,
    evaluate,
    page_websocket_url,
    sanitized_websocket_connections,
)


def verify_redacted_close_metadata() -> None:
    probe = object.__new__(DevTools)
    probe.websocket_connections = {}
    probe.websocket_target_types = {}
    probe.capture_navigation_network = False
    probe.tracked_network_requests = set()
    probe.websocket_handshakes = []
    probe.navigation_events = []
    probe.network_events = []
    probe._record_network_event(
        {
            "method": "Network.webSocketCreated",
            "params": {"requestId": "probe", "url": "wss://editor.fixture.test/probe"},
        }
    )
    raw_close_reason = b"sensitive-fixture-reason"
    payload = (1000).to_bytes(2, "big") + raw_close_reason
    probe._record_network_event(
        {
            "method": "Network.webSocketFrameReceived",
            "params": {
                "requestId": "probe",
                "response": {
                    "opcode": 8,
                    "payloadData": base64.b64encode(payload).decode("ascii"),
                },
            },
        }
    )
    connection = probe.websocket_connections["probe"]
    assert connection["close_code"] == 1000
    assert connection["close_direction"] == "received_by_browser"
    assert connection["close_reason_redacted"] == "present"
    assert raw_close_reason.decode() not in repr(connection)


class Fixture(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, _request: object, _client_address: object) -> None:
        # Browsers can close keep-alive probes during teardown; these are not
        # fixture failures and should not print exception traces.
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args: object) -> None:
        pass

    def do_GET(self) -> None:
        if self.headers.get("Upgrade", "").lower() == "websocket":
            self._websocket()
            return
        if self.path == "/":
            body = b'''<!doctype html><iframe src="http://iframe.other.test:PORT/frame"></iframe>
<script>new WebSocket("ws://editor.fixture.test:PORT/page");</script>'''.replace(b"PORT", str(self.server.server_port).encode())
        elif self.path == "/frame":
            body = b'''<!doctype html><script>
const a=new WebSocket("ws://editor.fixture.test:PORT/iframe-socket");
const worker=new Worker(URL.createObjectURL(new Blob([
  'const s=new WebSocket("ws://editor.fixture.test:PORT/worker-socket");'
],{type:"text/javascript"})));
</script>'''.replace(b"PORT", str(self.server.server_port).encode())
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _websocket(self) -> None:
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            self.send_error(400)
            return
        accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        try:
            self.wfile.write(b"\x81\x02ok")
            self.wfile.flush()
            if self.path == "/page":
                close_reason = b"fixture-only"
                close_payload = (1000).to_bytes(2, "big") + close_reason
                self.wfile.write(bytes((0x88, len(close_payload))) + close_payload)
                self.wfile.flush()
                # Complete the RFC 6455 close handshake. Closing the TCP socket immediately
                # after sending the server close frame makes Chromium report code 1006 on
                # slower runners even though it observed the preceding 101 upgrade.
                self.connection.settimeout(3)
                try:
                    self.connection.recv(1024)
                except (OSError, TimeoutError):
                    pass
                return
            # Keep iframe/worker channels live for the assertion. Their sockets
            # need no application data: handshake and open state are the proof.
            self.connection.settimeout(60)
            while self.connection.recv(1024):
                # Ignore masked client control frames in this short-lived fixture.
                continue
        except (OSError, TimeoutError):
            pass


def main() -> None:
    verify_redacted_close_metadata()
    chromium = os.environ.get("HOMEKHELPER_CHROMIUM", "/usr/bin/chromium")
    with Fixture(("127.0.0.1", 0), Handler) as fixture:
        port = fixture.server_port
        threading.Thread(target=fixture.serve_forever, daemon=True).start()
        profile = Path(tempfile.mkdtemp(prefix="hk-cdp-iframe-smoke-"))
        os.chmod(profile, 0o700)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            debug_port = reservation.getsockname()[1]
        process = subprocess.Popen(
            [
                chromium,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--site-per-process",
                "--host-resolver-rules=MAP *.fixture.test 127.0.0.1, MAP *.other.test 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE localhost",
                f"--user-data-dir={profile}",
                "--remote-debugging-address=127.0.0.1",
                f"--remote-debugging-port={debug_port}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            preexec_fn=lambda: os.sched_setaffinity(0, {min(os.sched_getaffinity(0))}),
        )
        devtools: DevTools | None = None
        try:
            for _ in range(100):
                try:
                    devtools = DevTools(page_websocket_url(debug_port))
                    break
                except (OSError, Exception) as error:
                    if process.poll() is not None:
                        raise RuntimeError("Chromium exited before CDP startup") from error
                    time.sleep(0.1)
            if devtools is None:
                raise RuntimeError("Chromium DevTools endpoint did not start")
            devtools.command("Page.enable")
            devtools.command("Network.enable")
            devtools.command(
                "Page.addScriptToEvaluateOnNewDocument",
                source=WEBSOCKET_CLOSE_MONITOR_SCRIPT,
            )
            devtools.command(
                "Target.setAutoAttach",
                autoAttach=True,
                waitForDebuggerOnStart=True,
                flatten=True,
            )
            devtools.capture_navigation_network = True
            devtools.command("Page.navigate", url=f"http://dashboard.fixture.test:{port}/")
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                evaluate(devtools, "document.readyState")
                targets = devtools.attached_target_types
                connections = devtools.websocket_connections
                page_close_events = json.loads(
                    evaluate(
                        devtools,
                        "JSON.stringify(window.__hkWebSocketClosures || [])",
                    )
                )
                exact = {
                    path: [
                        (key, value)
                        for key, value in connections.items()
                        if value.get("host") == "editor.fixture.test"
                        and value.get("path") == path
                        and value.get("handshake_status") == 101
                    ]
                    for path in ("/page", "/iframe-socket", "/worker-socket")
                }
                iframe_ok = any(
                    value.get("target_type") == "iframe"
                    and value.get("closed") is False
                    and key.split(":", 1)[0] in devtools.enabled_network_targets
                    for key, value in exact["/iframe-socket"]
                )
                worker_ok = any(
                    value.get("target_type") == "worker"
                    and value.get("closed") is False
                    and key.split(":", 1)[0] in devtools.enabled_network_targets
                    for key, value in exact["/worker-socket"]
                )
                page_is_not_candidate = bool(exact["/page"]) and all(
                    value.get("target_type") == "page"
                    and value.get("closed") is True
                    for _, value in exact["/page"]
                )
                page_close_metadata = any(
                    event.get("host") == "editor.fixture.test"
                    and event.get("path") == "/page"
                    and event.get("code") == 1000
                    and event.get("was_clean") is True
                    and event.get("reason_present") is True
                    and event.get("close_requested_by_page") is False
                    for event in page_close_events
                )
                if iframe_ok and worker_ok and page_is_not_candidate and page_close_metadata:
                    handshake_evidence = [
                        {
                            "path": path,
                            "target_type": value.get("target_type"),
                            "status": value.get("handshake_status"),
                            "closed": value.get("closed"),
                            "frame_error": value.get("frame_error"),
                        }
                        for path in ("/page", "/iframe-socket", "/worker-socket")
                        for _, value in exact[path]
                    ]
                    print(
                        json.dumps(
                            {
                                "targets": sorted(targets),
                                "websocket_handshakes": handshake_evidence,
                                "closed_page_frame_code_visible": any(
                                    value.get("close_code") is not None
                                    for _, value in exact["/page"]
                                ),
                                "page_close_metadata_redacted": page_close_metadata,
                                "result": "PASS",
                            }
                        )
                    )
                    return
                time.sleep(0.1)
            raise RuntimeError(
                "CDP iframe/worker smoke did not prove exact live sessions: "
                + json.dumps(
                    {
                        "targets": sorted(devtools.attached_target_types),
                        "enabled_network_targets": sorted(devtools.enabled_network_targets),
                        "connections": sanitized_websocket_connections(
                            devtools.websocket_connections,
                            "editor.fixture.test",
                        ),
                        "page_close_metadata_redacted": page_close_events,
                    },
                    sort_keys=True,
                )
            )
        finally:
            if devtools is not None:
                devtools.close()
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            fixture.shutdown()
            shutil.rmtree(profile)


if __name__ == "__main__":
    main()
