#!/usr/bin/env python3
"""Lightweight smoke budget for the HomeKhelper daemon.

Uses only the Python standard library so CI does not need benchmark tooling.
Linux RSS is read directly from /proc. Startup is measured until /api/v1/health
answers successfully.
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
from pathlib import Path
import signal
import socket
import statistics
import subprocess
import tempfile
import time
import urllib.request

TARGET_RSS_MIB = 50.0
TARGET_STARTUP_MS = 500.0
TARGET_WEB_SHELL_GZIP_BYTES = 500 * 1024
STARTUP_SAMPLES = 3


def current_rss_mib(pid: int) -> float | None:
    status = Path(f"/proc/{pid}/status")
    if not status.exists():
        return None
    for line in status.read_text().splitlines():
        if line.startswith("VmRSS:"):
            kib = int(line.split()[1])
            return kib / 1024.0
    return None


def reserve_loopback_port() -> int:
    """Choose a free loopback port without claiming the production default port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def compressed_web_shell_bytes() -> int:
    """Measure the assets embedded into the daemon's initial shell (HTML, CSS, entry point and ES modules)."""
    root = Path(__file__).resolve().parents[1] / "web"
    names = ["index.html", "app.js", "style.css"]
    names += sorted(str(path.relative_to(root)) for path in (root / "js").rglob("*.js"))
    payload = b"".join((root / name).read_bytes() for name in names)
    return len(gzip.compress(payload, compresslevel=9, mtime=0))


def wait_for_health(
    base_url: str,
    timeout: float,
    proc: subprocess.Popen[bytes],
    stderr,
) -> float:
    started = time.perf_counter()
    deadline = started + timeout
    while time.perf_counter() < deadline:
        exit_code = proc.poll()
        if exit_code is not None:
            stderr.seek(0)
            details = stderr.read().decode("utf-8", errors="replace").strip()
            suffix = f": {details}" if details else ""
            raise RuntimeError(f"daemon exited during startup with status {exit_code}{suffix}")
        try:
            with urllib.request.urlopen(f"{base_url}/api/v1/health", timeout=0.1) as response:
                if response.status == 200:
                    return (time.perf_counter() - started) * 1000.0
        except Exception:
            time.sleep(0.01)
    raise RuntimeError("daemon did not become healthy before timeout")


def main() -> int:
    parser = argparse.ArgumentParser()
    target_directory = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
    parser.add_argument(
        "--binary",
        default=str(target_directory / "release" / "homekhelperd"),
    )
    parser.add_argument("--enforce", action="store_true")
    args = parser.parse_args()

    binary = Path(args.binary).resolve()
    if not binary.exists():
        raise SystemExit(f"missing daemon binary: {binary}")

    startup_samples = []
    rss_samples = []
    for _ in range(STARTUP_SAMPLES):
        port = reserve_loopback_port()
        base_url = f"http://127.0.0.1:{port}"
        with tempfile.TemporaryDirectory(prefix="homekhelper-perf-") as workdir:
            with tempfile.TemporaryFile() as stderr:
                proc = subprocess.Popen(
                    [str(binary)],
                    cwd=workdir,
                    stdout=subprocess.DEVNULL,
                    stderr=stderr,
                    env={
                        **os.environ,
                        "HOMEKHELPER_LISTEN": f"127.0.0.1:{port}",
                        "RUST_BACKTRACE": "0",
                    },
                )
                try:
                    startup_samples.append(wait_for_health(base_url, 5.0, proc, stderr))
                    # Give allocator/runtime startup temporaries time to settle.
                    time.sleep(0.5)
                    rss_mib = current_rss_mib(proc.pid)
                    if rss_mib is not None:
                        rss_samples.append(rss_mib)
                finally:
                    if proc.poll() is None:
                        proc.send_signal(signal.SIGTERM)
                        try:
                            proc.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            proc.kill()

    startup_ms = statistics.median(startup_samples)
    rss_mib = statistics.median(rss_samples) if rss_samples else None
    result = {
        "startup_ms": round(startup_ms, 2),
        "startup_median_of_samples": STARTUP_SAMPLES,
        "startup_max_ms": round(max(startup_samples), 2),
        "startup_target_ms": TARGET_STARTUP_MS,
        "rss_mib": round(rss_mib, 2) if rss_mib is not None else None,
        "rss_target_mib": TARGET_RSS_MIB,
        "web_shell_gzip_bytes": compressed_web_shell_bytes(),
        "web_shell_gzip_target_bytes": TARGET_WEB_SHELL_GZIP_BYTES,
    }
    print(json.dumps(result, indent=2))

    if args.enforce:
        if startup_ms > TARGET_STARTUP_MS:
            print(f"median startup target exceeded: {startup_ms:.2f} ms")
            return 1
        if rss_mib is not None and rss_mib > TARGET_RSS_MIB:
            print(f"RSS target exceeded: {rss_mib:.2f} MiB")
            return 1
        if result["web_shell_gzip_bytes"] > TARGET_WEB_SHELL_GZIP_BYTES:
            print(
                "web shell gzip target exceeded: "
                f"{result['web_shell_gzip_bytes']} bytes"
            )
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
