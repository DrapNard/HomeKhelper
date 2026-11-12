#!/usr/bin/env python3
"""Focused tests for three-node WebSocket failure diagnostics."""

import json
import unittest

from nodes_websocket_probe import (
    DIAGNOSTIC_PREFIX,
    format_diagnostic,
    parse_diagnostics,
    _safe_response_headers,
)


class WebSocketDiagnosticTests(unittest.TestCase):
    def test_diagnostic_round_trips_from_mixed_ssh_output(self) -> None:
        marker = format_diagnostic(
            "handshake_status",
            expected_status=101,
            actual_status=502,
            status_line="HTTP/1.1 502 Bad Gateway",
            response_headers={"content-type": "application/json"},
            response_body='{"error":"upstream unavailable"}',
        )
        parsed = parse_diagnostics(f"journal line\n{marker}\nmore output\n")
        self.assertEqual(
            parsed,
            [
                {
                    "stage": "handshake_status",
                    "expected_status": 101,
                    "actual_status": 502,
                    "status_line": "HTTP/1.1 502 Bad Gateway",
                    "response_headers": {"content-type": "application/json"},
                    "response_body": '{"error":"upstream unavailable"}',
                }
            ],
        )

    def test_response_diagnostic_redacts_cookie_headers(self) -> None:
        safe = _safe_response_headers(
            {
                "set-cookie": "session=secret",
                "authorization": "Bearer secret",
                "sec-websocket-protocol": "hkh-e2e-v1",
            }
        )
        self.assertEqual(safe["set-cookie"], "<redacted>")
        self.assertEqual(safe["authorization"], "<redacted>")
        self.assertEqual(safe["sec-websocket-protocol"], "hkh-e2e-v1")

    def test_parser_rejects_malformed_structured_marker(self) -> None:
        with self.assertRaises(json.JSONDecodeError):
            parse_diagnostics(f"{DIAGNOSTIC_PREFIX}not-json")

    def test_parser_requires_stage_field(self) -> None:
        marker = DIAGNOSTIC_PREFIX + json.dumps({"actual_status": 502})
        with self.assertRaisesRegex(ValueError, "stage"):
            parse_diagnostics(marker)


if __name__ == "__main__":
    unittest.main()
