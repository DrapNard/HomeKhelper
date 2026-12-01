#!/usr/bin/env python3
"""Emit the canonical GitHub-release manifest for Linux generation core payloads."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path


def fail(message: str) -> "NoReturn":
    raise SystemExit(f"core payload manifest: {message}")


def digest_file(path: Path) -> str:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        fail(f"payload is not a regular file: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> None:
    if len(sys.argv) != 6:
        fail("usage: PACKAGE_ROOT TAG VERSION TARGET COMMIT")
    package_root = Path(sys.argv[1])
    tag, version, target, commit = sys.argv[2:]
    if not package_root.is_dir() or package_root.is_symlink():
        fail("package root must be a real directory")
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:[.-][A-Za-z0-9.-]+)?", tag):
        fail("invalid release tag")
    if tag != f"v{version}" or target not in {"linux-x86_64", "linux-aarch64"}:
        fail("release identity is inconsistent")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        fail("commit must be a full lowercase Git object ID")

    payloads: dict[str, str] = {}
    daemon = package_root / "artifacts" / "homekhelperd"
    payloads["bin/homekhelperd"] = digest_file(daemon)
    web_root = package_root / "web"
    if not web_root.is_dir() or web_root.is_symlink():
        fail("web payload directory is missing")
    for current, directories, filenames in os.walk(web_root, followlinks=False):
        current_path = Path(current)
        for name in sorted(directories):
            path = current_path / name
            if path.is_symlink() or not path.is_dir():
                fail(f"web payload contains a link or special directory: {path}")
        for name in sorted(filenames):
            path = current_path / name
            relative = path.relative_to(package_root).as_posix()
            if not re.fullmatch(r"web/[A-Za-z0-9._@+-]+(?:/[A-Za-z0-9._@+-]+)*", relative):
                fail(f"unsafe web payload path: {relative}")
            payloads[relative] = digest_file(path)
    if not any(path.startswith("web/") for path in payloads):
        fail("web payload directory is empty")

    manifest = {
        "format_version": 1,
        "repository": "DrapNard/HomeKhelper",
        "tag": tag,
        "version": version,
        "target": target,
        "commit": commit,
        "payload_sha256": dict(sorted(payloads.items())),
    }
    sys.stdout.write(json.dumps(manifest, separators=(",", ":"), ensure_ascii=True))


if __name__ == "__main__":
    main()
