#!/usr/bin/env python3
"""Loopback Docker Hub-compatible metadata fixture for the test-only daemon feature."""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


class FixtureHandler(BaseHTTPRequestHandler):
    digest = ""

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        path = urlsplit(self.path)
        if path.path == "/v2/search/repositories/":
            self._json(
                {
                    "results": [
                        {
                            "repo_name": "library/nginx",
                            "short_description": "Preloaded local nginx fixture",
                            "star_count": 1,
                            "is_official": True,
                        }
                    ]
                }
            )
        elif path.path == "/v2/repositories/library/nginx/tags":
            self._json({"results": [{"name": "latest", "last_updated": "2026-01-01T00:00:00Z"}]})
        elif path.path == "/token":
            self._json({"token": "loopback-fixture-token"})
        else:
            self.send_error(404)

    def do_HEAD(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        path = urlsplit(self.path)
        if path.path != "/v2/library/nginx/manifests/latest":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Docker-Content-Digest", self.digest)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _json(self, value: object) -> None:
        payload = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--digest", required=True)
    parser.add_argument("--port", type=int, default=18087)
    args = parser.parse_args()
    if len(args.digest) != 71 or not args.digest.startswith("sha256:") or any(
        char not in "0123456789abcdef" for char in args.digest[7:]
    ):
        raise SystemExit("--digest must be a lowercase sha256 digest")
    FixtureHandler.digest = args.digest
    ThreadingHTTPServer(("127.0.0.1", args.port), FixtureHandler).serve_forever()


if __name__ == "__main__":
    main()
