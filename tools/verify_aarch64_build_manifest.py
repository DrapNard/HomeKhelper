#!/usr/bin/env python3
"""Check ARM64 binary hashes against a manifest for the current GitHub source commit.

This detects mismatched or corrupted build inputs. The manifest is not a signature, and its
hashes do not prove who built the binaries; release trust comes from the public GitHub repository
and its HTTPS Release asset digest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import subprocess
from pathlib import Path
from typing import Any, NoReturn


FORMAT = "homekhelper-aarch64-build-manifest-v1"
REPOSITORY = "DrapNard/HomeKhelper"
HEX_256 = re.compile(r"^[0-9a-f]{64}$")
HEX_COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
BINARY_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
MAX_MANIFEST_SIZE = 64 * 1024


def fail(message: str) -> NoReturn:
    raise SystemExit(f"ARM64 build manifest: {message}")


def regular_file(path: Path, label: str) -> Path:
    try:
        resolved = path.resolve(strict=True)
        metadata = path.lstat()
    except OSError as error:
        fail(f"{label} is unavailable: {error}")
    if path.is_symlink() or not stat.S_ISREG(metadata.st_mode):
        fail(f"{label} must be a regular non-symlink file")
    return resolved


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def current_commit(source_root: Path) -> str:
    try:
        return subprocess.run(
            ["git", "-C", str(source_root), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as error:
        fail(f"cannot read the current source commit: {error}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--binary", action="append", required=True)
    arguments = parser.parse_args()

    manifest_path = regular_file(arguments.manifest, "build manifest")
    if manifest_path.stat().st_size > MAX_MANIFEST_SIZE:
        fail("build manifest exceeds the 64 KiB limit")
    source_root = arguments.source_root.resolve(strict=True)
    artifact_root = arguments.artifact_dir.resolve(strict=True)
    if not source_root.is_dir() or not artifact_root.is_dir():
        fail("source and artifact paths must be directories")
    if not HEX_COMMIT.fullmatch(arguments.source_commit):
        fail("requested source commit is malformed")
    if current_commit(source_root) != arguments.source_commit:
        fail("requested source commit differs from the checked-out Git HEAD")
    if not arguments.binary or len(arguments.binary) != len(set(arguments.binary)):
        fail("gate binary list is empty or contains duplicates")
    for name in arguments.binary:
        if not BINARY_NAME.fullmatch(name) or name in {".", ".."}:
            fail(f"gate binary name is unsafe: {name!r}")

    try:
        document = json.loads(
            manifest_path.read_text(encoding="utf-8"),
            object_pairs_hook=object_without_duplicates,
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        fail(f"build manifest JSON is invalid: {error}")
    if not isinstance(document, dict):
        fail("build manifest root must be a JSON object")
    expected_fields = {
        "format",
        "repository",
        "source_commit",
        "target",
        "profile",
        "builder_arch",
        "rustc",
        "cargo",
        "cargo_lock_sha256",
        "rust_toolchain_sha256",
        "artifacts",
    }
    if set(document) != expected_fields:
        fail("build manifest fields do not match the v1 schema")
    if document["format"] != FORMAT or document["repository"] != REPOSITORY:
        fail("manifest repository or format is unsupported")
    if document["source_commit"] != arguments.source_commit:
        fail("manifest source commit differs from the current checkout")
    if document["target"] != "aarch64-unknown-linux-gnu" or document["profile"] != "release":
        fail("manifest target/profile must be native Linux ARM64 release")
    if document["builder_arch"] != "aarch64":
        fail("manifest builder architecture is not ARM64")
    if not isinstance(document["rustc"], str) or not document["rustc"].strip():
        fail("manifest rustc version is empty")
    if not isinstance(document["cargo"], str) or not document["cargo"].strip():
        fail("manifest Cargo version is empty")

    for field, source_file in (
        ("cargo_lock_sha256", source_root / "Cargo.lock"),
        ("rust_toolchain_sha256", source_root / "rust-toolchain.toml"),
    ):
        expected_digest = document[field]
        if not isinstance(expected_digest, str) or not HEX_256.fullmatch(expected_digest):
            fail(f"{field} is malformed")
        source_file = regular_file(source_file, field.removesuffix("_sha256"))
        if sha256(source_file) != expected_digest:
            fail(f"{field} differs from the current checkout")

    artifact_digests = document["artifacts"]
    if not isinstance(artifact_digests, dict) or set(artifact_digests) != set(arguments.binary):
        fail("manifest executable set differs from the binaries required by this gate")
    for name in arguments.binary:
        digest = artifact_digests[name]
        if not isinstance(digest, str) or not HEX_256.fullmatch(digest):
            fail(f"artifact digest is malformed: {name}")
        binary_path = regular_file(artifact_root / name, f"artifact {name}")
        if not binary_path.stat().st_mode & 0o111:
            fail(f"artifact is not executable: {name}")
        if sha256(binary_path) != digest:
            fail(f"artifact bytes differ from the build manifest: {name}")

    print(f"verified ARM64 build manifest for {len(arguments.binary)} artifacts at {arguments.source_commit}")


if __name__ == "__main__":
    main()
