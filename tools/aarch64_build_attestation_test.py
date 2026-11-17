#!/usr/bin/env python3
"""Exercise ARM64 build provenance verification without building or booting a VM."""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "tools/verify_aarch64_build_attestation.py"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Aarch64BuildAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="homekhelper-arm64-attest-test-")
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.artifacts = self.root / "artifacts"
        self.source.mkdir()
        self.artifacts.mkdir()
        (self.source / "Cargo.lock").write_text("lock fixture\n", encoding="utf-8")
        (self.source / "rust-toolchain.toml").write_text("toolchain fixture\n", encoding="utf-8")
        self.binary = self.artifacts / "homekhelperd"
        self.binary.write_bytes(b"fixture native artifact")
        self.binary.chmod(0o755)
        self.private_key = self.root / "builder-key.pem"
        self.public_key = self.root / "builder-key.pub.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.private_key)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "openssl",
                "pkey",
                "-in",
                str(self.private_key),
                "-pubout",
                "-out",
                str(self.public_key),
            ],
            check=True,
            capture_output=True,
        )
        self.attestation = self.root / "build-attestation.json"
        self.signature = self.root / "build-attestation.sig"
        self.commit = "a" * 40
        self.write_signed_attestation()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_signed_attestation(self, *, commit: str | None = None) -> None:
        document = {
            "format": "homekhelper-aarch64-build-attestation-v1",
            "source_commit": commit or self.commit,
            "target": "aarch64-unknown-linux-gnu",
            "profile": "release",
            "builder_arch": "aarch64",
            "rustc": "rustc 1.97.1",
            "cargo": "cargo 1.97.1",
            "cargo_lock_sha256": digest(self.source / "Cargo.lock"),
            "rust_toolchain_sha256": digest(self.source / "rust-toolchain.toml"),
            "artifacts": {self.binary.name: digest(self.binary)},
        }
        self.attestation.write_text(
            json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(self.private_key),
                "-in",
                str(self.attestation),
                "-out",
                str(self.signature),
            ],
            check=True,
            capture_output=True,
        )

    def verify(self, *, expected_commit: str | None = None, public_key: Path | None = None):
        return subprocess.run(
            [
                "python3",
                str(VERIFY),
                "--attestation",
                str(self.attestation),
                "--signature",
                str(self.signature),
                "--public-key",
                str(public_key or self.public_key),
                "--source-root",
                str(self.source),
                "--source-commit",
                expected_commit or self.commit,
                "--artifact-dir",
                str(self.artifacts),
                "--binary",
                self.binary.name,
            ],
            capture_output=True,
            text=True,
        )

    def test_accepts_attested_current_source_and_exact_binary(self) -> None:
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("verified signed ARM64 build provenance", result.stdout)

    def test_rejects_different_source_commit(self) -> None:
        result = self.verify(expected_commit="b" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source commit differs", result.stderr)

    def test_rejects_binary_changed_after_attestation(self) -> None:
        self.binary.write_bytes(b"substituted executable")
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("artifact bytes differ", result.stderr)

    def test_rejects_public_key_shipped_with_artifacts(self) -> None:
        bundled_key = self.artifacts / "untrusted.pub.pem"
        bundled_key.write_bytes(self.public_key.read_bytes())
        result = self.verify(public_key=bundled_key)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outside the artifact directory", result.stderr)

    def test_rejects_public_key_shipped_with_source_checkout(self) -> None:
        bundled_key = self.source / "untrusted.pub.pem"
        bundled_key.write_bytes(self.public_key.read_bytes())
        result = self.verify(public_key=bundled_key)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outside the source checkout", result.stderr)

    def test_native_builder_compares_two_offline_release_builds(self) -> None:
        builder = (ROOT / "tools/create_aarch64_build_attestation.py").read_text(
            encoding="utf-8"
        )
        for required in (
            '"--offline"',
            '"--locked"',
            '"--jobs"',
            '"CARGO_BUILD_JOBS": "1"',
            '"CARGO_INCREMENTAL": "0"',
            '"SOURCE_DATE_EPOCH": "1"',
            '"--remap-path-prefix=',
            'f"--remap-path-prefix={target_directory}=/homekhelper/target"',
            'build_release(source_copy_a, temporary / "target-a")',
            'build_release(source_copy_b, temporary / "target-b")',
            "sha256(first_path) != sha256(second_path)",
            "native ARM64 release build is not reproducible",
            '"pkeyutl",\n                "-sign"',
        ):
            self.assertIn(required, builder)
        main = builder.split("def main() -> None:", maxsplit=1)[1]
        self.assertLess(main.index('["git", "status"'), main.index("private_key_input"))
        self.assertLess(main.index("private_key_input"), main.index("build_release(source_copy_a"))
        self.assertNotIn("build_release(ROOT,", main)

    @unittest.skipIf(platform.machine() in {"aarch64", "arm64"}, "requires a non-ARM64 host")
    def test_native_builder_refuses_x86_before_key_or_build_access(self) -> None:
        builder = ROOT / "tools/create_aarch64_build_attestation.py"
        result = subprocess.run(
            [
                "python3",
                str(builder),
                "/missing/private-key",
                "/missing/attestation",
                "/missing/signature",
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must run on a native Linux ARM64 builder", result.stderr)


if __name__ == "__main__":
    unittest.main()
