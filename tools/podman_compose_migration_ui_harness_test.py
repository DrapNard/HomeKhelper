#!/usr/bin/env python3
"""Keep the installed Compose browser gate strict about UI completion."""

import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import podman_compose_migration_ui_browser_e2e as migration_ui


class ComposeMigrationUiCompletionTest(unittest.TestCase):
    def test_success_requires_editor_to_return_to_apps(self):
        with self.assertRaisesRegex(RuntimeError, "did not report completion"):
            migration_ui.require_compose_migration_ui_completion(
                {
                    "ready": False,
                    "editorStillRunning": True,
                    "migrationStatus": "Copying worker/data (2/2)",
                    "toast": "",
                },
                inject_second_copy_failure=False,
            )

    def test_success_accepts_completed_ui_sentinel(self):
        migration_ui.require_compose_migration_ui_completion(
            {"ready": True, "editorStillRunning": False},
            inject_second_copy_failure=False,
        )

    def test_rollback_scenario_uses_its_error_result_instead(self):
        migration_ui.require_compose_migration_ui_completion(
            {"error": "injected lost response", "copyCount": 2},
            inject_second_copy_failure=True,
        )


if __name__ == "__main__":
    unittest.main()
