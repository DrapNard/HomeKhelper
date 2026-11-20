from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from storage_migration_runtime import normalize_request_runtime, resolve_runtime


class StorageMigrationRuntimeTests(unittest.TestCase):
    def test_docker_remains_default_and_both_runtimes_are_supported(self) -> None:
        self.assertEqual(resolve_runtime(None), "docker")
        self.assertEqual(resolve_runtime(""), "docker")
        self.assertEqual(resolve_runtime("docker"), "docker")
        self.assertEqual(resolve_runtime("podman"), "podman")

    def test_unknown_runtime_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "must be docker or podman"):
            resolve_runtime("containerd")

    def test_nested_helper_requests_use_selected_runtime_only_at_runtime_fields(self) -> None:
        source = {
            "copy_managed_volume": {
                "copy": {"runtime": "docker", "container": "copy-e2e", "volume": "config"}
            },
            "metadata": {"description": "docker and podman stay ordinary text"},
            "items": [{"runtime": "podman", "other": "docker"}],
        }
        self.assertEqual(
            normalize_request_runtime(source, "podman"),
            {
                "copy_managed_volume": {
                    "copy": {
                        "runtime": "podman",
                        "container": "copy-e2e",
                        "volume": "config",
                    }
                },
                "metadata": {"description": "docker and podman stay ordinary text"},
                "items": [{"runtime": "podman", "other": "docker"}],
            },
        )

    def test_cli_resolves_and_rewrites_json_for_the_guest(self) -> None:
        module = Path(__file__).with_name("storage_migration_runtime.py")
        resolved = subprocess.run(
            [sys.executable, str(module), "resolve", "podman"],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(resolved.stdout.strip(), "podman")
        with tempfile.TemporaryDirectory() as directory:
            request_path = Path(directory) / "request.json"
            request_path.write_text(
                json.dumps({"operation": {"runtime": "docker"}}), encoding="utf-8"
            )
            rewritten = subprocess.run(
                [sys.executable, str(module), "rewrite", "podman", str(request_path)],
                check=True,
                capture_output=True,
                text=True,
            )
        self.assertEqual(json.loads(rewritten.stdout), {"operation": {"runtime": "podman"}})


if __name__ == "__main__":
    unittest.main()
