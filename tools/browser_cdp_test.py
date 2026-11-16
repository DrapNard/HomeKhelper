#!/usr/bin/env python3
"""Unit checks for bounded Chromium DevTools polling and redacted socket diagnostics."""

from __future__ import annotations

import unittest

from ui_browser_vm_e2e import DevTools, evaluate


class FakeSocket:
    def __init__(self) -> None:
        self.timeout = 300.0

    def gettimeout(self) -> float:
        return self.timeout

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout


class FakeDevTools:
    def __init__(self) -> None:
        self.socket = FakeSocket()

    def command(self, method: str, **_params: object) -> dict:
        raise TimeoutError(f"simulated {method} timeout")


class BrowserCdpTests(unittest.TestCase):
    def test_runtime_evaluation_timeout_is_bounded_and_restored(self) -> None:
        devtools = FakeDevTools()

        with self.assertRaisesRegex(RuntimeError, "Runtime.evaluate timed out"):
            evaluate(devtools, "document.readyState", timeout=2)

        self.assertEqual(devtools.socket.gettimeout(), 300.0)

    def test_websocket_handshake_capture_redacts_query_and_headers(self) -> None:
        devtools = DevTools.__new__(DevTools)
        devtools.capture_navigation_network = True
        devtools.navigation_events = []
        devtools.websocket_handshakes = []
        devtools.tracked_network_requests = set()
        devtools.network_events = []

        devtools._record_network_event(
            {
                "method": "Network.webSocketCreated",
                "params": {
                    "requestId": "socket-1",
                    "url": "wss://editor.example.test/socket?ticket=private",
                },
            }
        )
        devtools._record_network_event(
            {
                "method": "Network.webSocketHandshakeResponseReceived",
                "params": {
                    "requestId": "socket-1",
                    "response": {
                        "status": 101,
                        "headers": {"Set-Cookie": "private=secret"},
                    },
                },
            }
        )

        self.assertEqual(devtools.websocket_handshakes, [{"status": 101}])
        self.assertEqual(devtools.navigation_events[0]["host"], "editor.example.test")
        self.assertEqual(devtools.navigation_events[0]["path"], "/socket")
        diagnostic = repr(devtools.navigation_events)
        self.assertNotIn("private", diagnostic)
        self.assertNotIn("ticket", diagnostic)


if __name__ == "__main__":
    unittest.main()
