#!/usr/bin/env python3
"""Rebuild native Linux ARM64 artifacts twice, compare them, and sign their provenance."""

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


def build_release(workspace: Path, target_directory: Path) -> None:
    """Build a clean source tree without network access and with one Cargo job."""
    environment = os.environ.copy()
    environment.update(
        {
            "CARGO_BUILD_JOBS": "1",
            "CARGO_INCREMENTAL": "0",
            "CARGO_TARGET_DIR": str(target_directory),
            "RUSTFLAGS": (
                f"--remap-path-prefix={workspace}=/homekhelper/source "
                f"--remap-path-prefix={target_directory}=/homekhelper/target"
            ),
            "SOURCE_DATE_EPOCH": "1",
        }
    )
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
        cwd=workspace,
        env=environment,
        check=True,
    )


def main() -> None:
    if len(sys.argv) != 4:
        fail(
            "usage: create_aarch64_build_attestation.py PRIVATE_ED25519_KEY "
            "ATTESTATION.json SIGNATURE"
        )
    if platform.machine() not in {"aarch64", "arm64"}:
        fail("must run on a native Linux ARM64 builder")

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

    target_root = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    target_root.mkdir(parents=True, exist_ok=True)
    artifact_root = target_root / "release"
    if artifact_root.is_symlink():
        fail("release artifact directory must not be a symlink")
    artifact_root.mkdir(parents=True, exist_ok=True)
    rustc_verbose = subprocess.run(
        ["rustc", "-vV"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout
    rustc_host = next(
        (
            line.removeprefix("host: ")
            for line in rustc_verbose.splitlines()
            if line.startswith("host: ")
        ),
        "",
    )
    if rustc_host != "aarch64-unknown-linux-gnu":
        fail(f"native Rust host is not aarch64-unknown-linux-gnu: {rustc_host!r}")
    toolchain_match = re.search(
        r'(?m)^\s*channel\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*$',
        (ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"),
    )
    if not toolchain_match:
        fail("rust-toolchain.toml does not pin a stable numeric toolchain")
    rustc_version = rustc_verbose.splitlines()[0]
    if not rustc_version.startswith(f"rustc {toolchain_match.group(1)} "):
        fail(f"rustc version does not match the pinned toolchain: {rustc_version!r}")

    with tempfile.TemporaryDirectory(
        prefix=".homekhelper-aarch64-repro-", dir=target_root
    ) as temporary_directory:
        temporary = Path(temporary_directory)
        source_copy_a = temporary / "source-a"
        source_copy_b = temporary / "source-b"
        source_copy_a.mkdir(mode=0o700)
        source_copy_b.mkdir(mode=0o700)
        source_archive = temporary / "source.tar"
        subprocess.run(
            ["git", "archive", "--format=tar", "--output", str(source_archive), commit],
            cwd=ROOT,
            check=True,
        )
        for source_copy in (source_copy_a, source_copy_b):
            subprocess.run(
                [
                    "tar",
                    "--extract",
                    "--file",
                    str(source_archive),
                    "--directory",
                    str(source_copy),
                ],
                check=True,
            )
        build_release(source_copy_a, temporary / "target-a")
        build_release(source_copy_b, temporary / "target-b")

        first_release = temporary / "target-a" / "release"
        second_release = temporary / "target-b" / "release"
        reproducible_binaries = list(BINARIES)
        optional_worker = "homekhelper-wasm-component-worker"
        first_has_worker = (first_release / optional_worker).exists()
        second_has_worker = (second_release / optional_worker).exists()
        if first_has_worker != second_has_worker:
            fail("the optional WASM component worker differs between the two ARM64 builds")
        if first_has_worker:
            reproducible_binaries.append(optional_worker)
        elif (artifact_root / optional_worker).exists() or (
            artifact_root / optional_worker
        ).is_symlink():
            fail("stale optional WASM component worker exists in the release artifact directory")

        for binary in reproducible_binaries:
            first_path = first_release / binary
            second_path = second_release / binary
            if (
                first_path.is_symlink()
                or second_path.is_symlink()
                or not first_path.is_file()
                or not second_path.is_file()
                or not first_path.stat().st_mode & 0o111
                or not second_path.stat().st_mode & 0o111
            ):
                fail(f"required executable missing from a reproducible build: {binary}")
            first_description = subprocess.run(
                ["file", "-b", "--", str(first_path)],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            second_description = subprocess.run(
                ["file", "-b", "--", str(second_path)],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            if "ELF" not in first_description or "aarch64" not in first_description:
                fail(f"release binary is not an AArch64 ELF executable: {binary}")
            if "ELF" not in second_description or "aarch64" not in second_description:
                fail(f"second build is not an AArch64 ELF executable: {binary}")
            if sha256(first_path) != sha256(second_path):
                fail(f"native ARM64 release build is not reproducible: {binary}")

        for binary in reproducible_binaries:
            first_path = first_release / binary
            destination = artifact_root / binary
            if destination.is_symlink() or (destination.exists() and not destination.is_file()):
                fail(f"release output path is unsafe: {destination}")
            with tempfile.NamedTemporaryFile(
                mode="wb", dir=artifact_root, prefix=f".{binary}.", delete=False
            ) as output:
                temporary_artifact = Path(output.name)
                with first_path.open("rb") as source:
                    output.write(source.read())
            temporary_artifact.chmod(0o755)
            os.replace(temporary_artifact, destination)

    artifacts: dict[str, str] = {}
    for binary in (*BINARIES, optional_worker):
        path = artifact_root / binary
        if binary == optional_worker and not path.exists() and not path.is_symlink():
            continue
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
            fail(
                f"release binary is not an AArch64 ELF executable: {binary}: "
                f"{description.strip()}"
            )
        artifacts[binary] = sha256(path)

    document = {
        "format": "homekhelper-aarch64-build-attestation-v1",
        "source_commit": commit,
        "target": "aarch64-unknown-linux-gnu",
        "profile": "release",
        "builder_arch": "aarch64",
        "rustc": rustc_version,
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
        public_key = temporary_path / "attestation.pub.pem"
        unsigned.write_bytes(payload)
        subprocess.run(
            ["openssl", "pkey", "-in", str(private_key), "-pubout", "-out", str(public_key)],
            check=True,
        )
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(private_key),
                "-in",
                str(unsigned),
                "-out",
                str(signature),
            ],
            check=True,
        )
        # O_EXCL semantics prevent a raced caller from silently replacing prior evidence.
        with attestation_path.open("xb") as output:
            output.write(payload)
        with signature_path.open("xb") as output:
            output.write(signature.read_bytes())
        verification = [
            "python3",
            str(ROOT / "tools/verify_aarch64_build_attestation.py"),
            "--attestation",
            str(attestation_path),
            "--signature",
            str(signature_path),
            "--public-key",
            str(public_key),
            "--source-root",
            str(ROOT),
            "--source-commit",
            commit,
            "--artifact-dir",
            str(artifact_root),
        ]
        for binary in artifacts:
            verification.extend(("--binary", binary))
        subprocess.run(verification, check=True)
        print(
            f"signed reproducible native ARM64 build provenance for commit {commit} "
            f"({len(reproducible_binaries)} binaries compared)"
        )


if __name__ == "__main__":
    main()
