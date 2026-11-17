#!/usr/bin/env python3
"""Verify trusted provenance for binaries entering the ARM64 installer gate.

The detached Ed25519 key must be pinned outside the artifact directory. The signer attests that
these exact binaries came from the named clean source commit and locked release build.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, NoReturn


FORMAT = "homekhelper-aarch64-build-attestation-v1"
HEX_256 = re.compile(r"^[0-9a-f]{64}$")
HEX_COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


def fail(message: str) -> "NoReturn":
    raise SystemExit(f"ARM64 build attestation: {message}")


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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attestation", type=Path, required=True)
    parser.add_argument("--signature", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--binary", action="append", required=True)
    arguments = parser.parse_args()

    attestation_path = regular_file(arguments.attestation, "attestation")
    signature_path = regular_file(arguments.signature, "signature")
    public_key_path = regular_file(arguments.public_key, "trusted public key")
    source_root = arguments.source_root.resolve(strict=True)
    artifact_root = arguments.artifact_dir.resolve(strict=True)
    if not source_root.is_dir() or not artifact_root.is_dir():
        fail("source and artifact paths must be directories")
    for controlled_directory, label in (
        (artifact_root, "artifact directory"),
        (source_root, "source checkout"),
    ):
        try:
            public_key_path.relative_to(controlled_directory)
        except ValueError:
            continue
        fail(f"trusted public key must be provisioned outside the {label}")

    if not HEX_COMMIT.fullmatch(arguments.source_commit):
        fail("current source commit is malformed")

    try:
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-inkey",
                str(public_key_path),
                "-in",
                str(attestation_path),
                "-sigfile",
                str(signature_path),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError):
        fail("signature is invalid under the independently trusted public key")

    try:
        document = json.loads(
            attestation_path.read_text(encoding="utf-8"),
            object_pairs_hook=object_without_duplicates,
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        fail(f"attestation JSON is invalid: {error}")
    if not isinstance(document, dict):
        fail("attestation root must be a JSON object")

    expected_fields = {
        "format",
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
        fail("attestation fields do not match the v1 schema")
    if document["format"] != FORMAT:
        fail("unsupported attestation format")
    if document["source_commit"] != arguments.source_commit:
        fail("attested source commit differs from the current checkout")
    if document["target"] != "aarch64-unknown-linux-gnu" or document["profile"] != "release":
        fail("attested target/profile must be native Linux ARM64 release")
    if document["builder_arch"] != "aarch64":
        fail("attested builder architecture is not ARM64")
    if not isinstance(document["rustc"], str) or not document["rustc"].strip():
        fail("attested rustc version is empty")
    if not isinstance(document["cargo"], str) or not document["cargo"].strip():
        fail("attested Cargo version is empty")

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
        fail("attested executable set differs from the binaries required by this gate")
    if len(arguments.binary) != len(set(arguments.binary)):
        fail("gate binary list contains duplicates")
    for name in arguments.binary:
        digest = artifact_digests[name]
        if not isinstance(digest, str) or not HEX_256.fullmatch(digest):
            fail(f"artifact digest is malformed: {name}")
        binary_path = regular_file(artifact_root / name, f"artifact {name}")
        if not binary_path.stat().st_mode & 0o111:
            fail(f"artifact is not executable: {name}")
        if sha256(binary_path) != digest:
            fail(f"artifact bytes differ from signed provenance: {name}")

    print(f"verified signed ARM64 build provenance for {len(arguments.binary)} artifacts")


if __name__ == "__main__":
    main()
