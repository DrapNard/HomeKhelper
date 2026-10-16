#!/usr/bin/env python3
"""Exercise release-runner failure reporting without a VM or network access."""

from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


SOURCE = (Path(__file__).parent / "linux_v0_acceptance.sh").read_text()


def shell_function(name: str, next_comment: str) -> str:
    start = SOURCE.index(f"{name}() {{")
    return SOURCE[start:SOURCE.index(next_comment, start)]


class AcceptanceHarnessTests(unittest.TestCase):
    def test_failed_step_preserves_output_and_stops_later_steps(self) -> None:
        runner = shell_function("run", "\n# The installer")
        for exit_code in (0, 7):
            with self.subTest(exit_code=exit_code), tempfile.TemporaryDirectory() as record:
                script = (
                    "set -euo pipefail\n"
                    f"record_directory={shlex.quote(record)}\n"
                    'results_file="$record_directory/results.tsv"\n'
                    "step_number=0\n"
                    f"{runner}\n"
                    f"run bash -c 'echo fixture; exit {exit_code}'\n"
                    'touch "$record_directory/continued"\n'
                )
                result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
                self.assertEqual(result.returncode, exit_code, result.stderr)
                self.assertEqual(Path(record, "01.log").read_text(), "fixture\n")
                columns = Path(record, "results.tsv").read_text().split("\t")
                self.assertEqual(columns[1], "passed" if exit_code == 0 else "failed")
                self.assertEqual(int(columns[2]), exit_code)
                self.assertEqual(Path(record, "continued").exists(), exit_code == 0)

    def test_conflicting_bootstrap_does_not_prove_authentication(self) -> None:
        bootstrap = shell_function("bootstrap_acceptance_administrator", "\n# The non-mutating")
        for response, exit_code in (
            ("login:200", 0),
            ("bootstrap:201", 0),
            ("bootstrap:409", 1),
            ("bootstrap:400", 1),
            ("bootstrap:500", 1),
        ):
            with self.subTest(response=response):
                script = (
                    "set -euo pipefail\n"
                    "HOMEKHELPER_VM_ADMIN_PASSWORD=fixture\n"
                    "HOMEKHELPER_VM_ROOT=/unused\n"
                    "ssh() { cat >/dev/null; printf %s "
                    f"{shlex.quote(response)}; }}\n"
                    f"{bootstrap}\nbootstrap_acceptance_administrator\n"
                )
                result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
                self.assertEqual(result.returncode, exit_code, result.stderr)


if __name__ == "__main__":
    unittest.main()
