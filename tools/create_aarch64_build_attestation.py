#!/usr/bin/env python3
"""Build native Linux ARM64 release executables and sign their source provenance."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NoReturn


ROOT = Path(__file__).resolve().parents[1]
BINARIES = (
    "homekhelperd",
    "homekhelper-privileged",
    "homekhelper-webdav",
    "homekhelper-generation-resolver",
    "homekhelper-buildd",
    "homectl",
    "corec",
)


def fail(message: str) -> "NoReturn":
    raise SystemExit(f"ARM64 provenance builder: {message}")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    if len(sys.argv) != 4:
        fail(
            "usage: create_aarch64_build_attestation.py PRIVATE_ED25519_KEY "
            "ATTESTATION.json SIGNATURE"
        )
    if platform.machine() not in {"aarch64", "arm64"}:
        fail("must run on a native Linux ARM64 builder")

    private_key_input = Path(sys.argv[1])
    key_stat = private_key_input.lstat()
    if private_key_input.is_symlink() or not stat.S_ISREG(key_stat.st_mode):
        fail("signing key must be a regular non-symlink file")
    if stat.S_IMODE(key_stat.st_mode) & 0o077:
        fail("signing key must not be accessible by group or other users")
    if os.getuid() != key_stat.st_uid:
        fail("signing key must be owned by the current builder account")
    private_key = private_key_input.resolve(strict=True)
    try:
        private_key.relative_to(ROOT)
    except ValueError:
        pass
    else:
        fail("signing key must be provisioned outside the source checkout")
    attestation_input = Path(sys.argv[2])
    signature_input = Path(sys.argv[3])
    if attestation_input.exists() or attestation_input.is_symlink() \
        or signature_input.exists() or signature_input.is_symlink():
        fail("refusing to replace existing attestation outputs")
    attestation_path = attestation_input.parent.resolve(strict=True) / attestation_input.name
    signature_path = signature_input.parent.resolve(strict=True) / signature_input.name

    status = subprocess.run(
        ["git", "status", "--porcelain=v1", "--untracked-files=all"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    if status:
        fail("source checkout must be clean")
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.strip()
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit):
        fail("Git HEAD is not a valid commit")

    target_root = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    artifact_root = target_root / "release"
    cargo_env = os.environ.copy()
    cargo_env["CARGO_BUILD_JOBS"] = "1"
    try:
        build_cpu = min(os.sched_getaffinity(0))
    except (AttributeError, OSError, ValueError):
        fail("cannot determine an allowed CPU for the one-core build")
    subprocess.run(
        [
            "nice",
            "-n",
            "19",
            "taskset",
            "-c",
            str(build_cpu),
            "cargo",
            "build",
            "--release",
            "--workspace",
            "--locked",
            "--offline",
            "--jobs",
            "1",
        ],
        cwd=ROOT,
        env=cargo_env,
        check=True,
    )
    rustc_verbose = subprocess.run(
        ["rustc", "-vV"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout
    rustc_host = next(
        (line.removeprefix("host: ") for line in rustc_verbose.splitlines() if line.startswith("host: ")),
        "",
    )
    if rustc_host != "aarch64-unknown-linux-gnu":
        fail(f"native Rust host is not aarch64-unknown-linux-gnu: {rustc_host!r}")

    artifacts: dict[str, str] = {}
    for binary in BINARIES:
        path = artifact_root / binary
        try:
            metadata = path.lstat()
        except OSError as error:
            fail(f"required release binary is missing: {binary}: {error}")
        if not stat.S_ISREG(metadata.st_mode) or not metadata.st_mode & 0o111:
            fail(f"release binary is not a regular executable: {binary}")
        description = subprocess.run(
            ["file", "-b", "--", str(path)], check=True, capture_output=True, text=True
        ).stdout
        if "ELF" not in description or "aarch64" not in description:
            fail(f"release binary is not an AArch64 ELF executable: {binary}: {description.strip()}")
        artifacts[binary] = sha256(path)
    worker = artifact_root / "homekhelper-wasm-component-worker"
    if worker.exists() or worker.is_symlink():
        description = subprocess.run(
            ["file", "-b", "--", str(worker)], check=True, capture_output=True, text=True
        ).stdout
        if worker.is_symlink() or not worker.is_file() or not worker.stat().st_mode & 0o111:
            fail("optional component worker is not a regular executable")
        if "ELF" not in description or "aarch64" not in description:
            fail("optional component worker is not an AArch64 ELF executable")
        artifacts[worker.name] = sha256(worker)

    document = {
        "format": "homekhelper-aarch64-build-attestation-v1",
        "source_commit": commit,
        "target": "aarch64-unknown-linux-gnu",
        "profile": "release",
        "builder_arch": "aarch64",
        "rustc": rustc_verbose.splitlines()[0],
        "cargo": subprocess.run(
            ["cargo", "--version"], check=True, capture_output=True, text=True
        ).stdout.strip(),
        "cargo_lock_sha256": sha256(ROOT / "Cargo.lock"),
        "rust_toolchain_sha256": sha256(ROOT / "rust-toolchain.toml"),
        "artifacts": artifacts,
    }
    payload = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()
    attestation_path.parent.mkdir(parents=True, exist_ok=True)
    signature_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="homekhelper-arm64-attestation-") as temporary:
        temporary_path = Path(temporary)
        unsigned = temporary_path / "attestation.json"
        signature = temporary_path / "attestation.sig"
        unsigned.write_bytes(payload)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(private_key), "-in", str(unsigned), "-out", str(signature)],
            check=True,
        )
        # O_EXCL semantics prevent a raced caller from silently replacing prior evidence.
        with attestation_path.open("xb") as output:
            output.write(payload)
        with signature_path.open("xb") as output:
            output.write(signature.read_bytes())
    print(f"signed native ARM64 build provenance for commit {commit}")


if __name__ == "__main__":
    main()
