#!/usr/bin/env python3
"""Exercise ARM64 build manifest validation without signing or building a VM."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "tools/verify_aarch64_build_manifest.py"
FORMAT = "homekhelper-aarch64-build-manifest-v1"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Aarch64BuildManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="homekhelper-arm64-manifest-test-")
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.artifacts = self.root / "artifacts"
        self.source.mkdir()
        self.artifacts.mkdir()
        (self.source / "Cargo.lock").write_text("lock fixture\n", encoding="utf-8")
        (self.source / "rust-toolchain.toml").write_text(
            "toolchain fixture\n", encoding="utf-8"
        )
        self.binary = self.artifacts / "homekhelperd"
        self.binary.write_bytes(b"fixture native artifact")
        self.binary.chmod(0o755)
        subprocess.run(["git", "init", "--quiet", str(self.source)], check=True)
        subprocess.run(
            ["git", "-C", str(self.source), "config", "user.name", "Manifest test"], check=True
        )
        subprocess.run(
            ["git", "-C", str(self.source), "config", "user.email", "manifest@example.invalid"],
            check=True,
        )
        subprocess.run(["git", "-C", str(self.source), "add", "Cargo.lock", "rust-toolchain.toml"], check=True)
        subprocess.run(
            ["git", "-C", str(self.source), "commit", "--quiet", "-m", "fixture"], check=True
        )
        self.commit = subprocess.run(
            ["git", "-C", str(self.source), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        self.manifest = self.root / "build-manifest.json"
        self.write_manifest()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def document(self) -> dict[str, object]:
        return {
            "format": FORMAT,
            "repository": "DrapNard/HomeKhelper",
            "source_commit": self.commit,
            "target": "aarch64-unknown-linux-gnu",
            "profile": "release",
            "builder_arch": "aarch64",
            "rustc": "rustc 1.97.1",
            "cargo": "cargo 1.97.1",
            "cargo_lock_sha256": digest(self.source / "Cargo.lock"),
            "rust_toolchain_sha256": digest(self.source / "rust-toolchain.toml"),
            "artifacts": {self.binary.name: digest(self.binary)},
        }

    def write_manifest(self, document: dict[str, object] | None = None) -> None:
        self.manifest.write_text(
            json.dumps(document or self.document(), sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )

    def verify(self, *, expected_commit: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                "python3",
                str(VERIFY),
                "--manifest",
                str(self.manifest),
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

    def test_accepts_current_commit_and_exact_binary_hashes(self) -> None:
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("verified ARM64 build manifest", result.stdout)

    def test_rejects_source_commit_other_than_checkout_head(self) -> None:
        result = self.verify(expected_commit="b" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from the checked-out Git HEAD", result.stderr)

    def test_rejects_manifest_with_wrong_source_commit(self) -> None:
        document = self.document()
        document["source_commit"] = "b" * 40
        self.write_manifest(document)
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("manifest source commit differs", result.stderr)

    def test_rejects_binary_changed_after_manifest_creation(self) -> None:
        self.binary.write_bytes(b"substituted executable")
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("artifact bytes differ", result.stderr)

    def test_rejects_source_input_changed_after_manifest_creation(self) -> None:
        (self.source / "Cargo.lock").write_text("changed lock fixture\n", encoding="utf-8")
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cargo_lock_sha256 differs", result.stderr)

    def test_rejects_manifest_for_another_repository(self) -> None:
        document = self.document()
        document["repository"] = "somebody-else/HomeKhelper"
        self.write_manifest(document)
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("repository or format is unsupported", result.stderr)

    def test_rejects_duplicate_json_members(self) -> None:
        self.manifest.write_text('{"format":"x","format":"y"}', encoding="utf-8")
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate JSON member", result.stderr)

    def test_manifest_pipeline_has_no_signing_key_or_signature_operation(self) -> None:
        builder = (ROOT / "tools/create_aarch64_build_manifest.py").read_text(encoding="utf-8")
        verifier = VERIFY.read_text(encoding="utf-8")
        for required in (
            '"--offline"',
            '"--locked"',
            '"--jobs"',
            '"CARGO_BUILD_JOBS": "1"',
            '"CARGO_INCREMENTAL": "0"',
            '"SOURCE_DATE_EPOCH": "1"',
            'build_release(source_copy_a, temporary / "target-a")',
            'build_release(source_copy_b, temporary / "target-b")',
            "sha256(first_path) != sha256(second_path)",
        ):
            self.assertIn(required, builder)
        for forbidden in ("private_key", "openssl", "pkeyutl", "Ed25519"):
            self.assertNotIn(forbidden, builder)
            self.assertNotIn(forbidden, verifier)


if __name__ == "__main__":
    unittest.main()
