#!/usr/bin/env python3
"""Exercise the installer readiness fallback without curl against loopback only."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import threading


REPOSITORY = Path(__file__).resolve().parents[1]
HEALTH_HELPER = REPOSITORY / "packaging/installer-health.sh"


class HealthHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        assert self.path == "/api/v1/health"
        body = self.server.body
        self.send_response(self.server.status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    def log_message(self, _format, *_args):
        pass


def probe(server, status, body):
    server.status = status
    server.body = body
    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; homekhelper_probe_health_without_curl "$2"',
            "installer-health-test",
            str(HEALTH_HELPER),
            str(server.server_port),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return result.returncode == 0


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), HealthHandler)
    server.daemon_threads = True
    server.status = 200
    server.body = b'{"status":"ok"}'
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        assert probe(server, 200, b'{"status": "ok"}')
        assert not probe(server, 503, b'{"status":"ok"}')
        assert not probe(server, 200, b'{"status":"starting"}')
        assert not probe(server, 200, b'{"status":"starting","detail":"\\"status\\":\\"ok\\""}')
        assert not probe(server, 200, b'{"nested":{"status":"ok"}}')
        assert not probe(server, 200, b'not-json {"status":"ok"}')
        assert not probe(server, 200, b"x" * 8192 + b'{"status":"ok"}')
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
    print("Installer no-curl HTTP health probe passed.")


if __name__ == "__main__":
    main()
