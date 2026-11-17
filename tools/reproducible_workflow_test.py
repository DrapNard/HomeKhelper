#!/usr/bin/env python3
"""Keep same-runner, GitHub multi-runner, and optional SSH builder evidence distinct."""

from pathlib import Path
import re

import yaml


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml"


def job_block(workflow: str, name: str) -> str:
    jobs = list(re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):\s*$", workflow))
    for index, match in enumerate(jobs):
        if match.group(1) == name:
            end = jobs[index + 1].start() if index + 1 < len(jobs) else len(workflow)
            return workflow[match.end() : end]
    raise AssertionError(f"workflow job `{name}` is missing")


def main() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    parsed = yaml.load(workflow, Loader=yaml.BaseLoader)
    assert isinstance(parsed, dict) and isinstance(parsed.get("jobs"), dict)

    local = job_block(workflow, "reproducible-release-binaries")
    assert local.index("cargo fetch --locked") < local.index("make reproducibility-check")
    assert "Compare independent source copies" in local

    runner_a = job_block(workflow, "reproducible-independent-runner-a")
    runner_b = job_block(workflow, "reproducible-independent-runner-b")
    assert "runs-on: ubuntu-24.04" in runner_a
    assert runner_a.index("cargo fetch --locked") < runner_a.index("cargo build --offline --locked")
    assert "SOURCE_DATE_EPOCH=1" in runner_a
    assert "--remap-path-prefix=$GITHUB_WORKSPACE=/homekhelper/source" in runner_a
    assert "CARGO_BUILD_JOBS=1" in runner_a
    assert "sha256sum" in runner_a
    assert "-p homekhelperd -p corec" in runner_a
    assert "corec_sha256=$corec_sha256" in runner_a
    assert "`corec`" in runner_a
    assert "runs-on: ubuntu-24.04" in runner_b
    assert "needs: [reproducible-independent-runner-a]" in runner_b
    assert runner_b.index("cargo fetch --locked") < runner_b.index("cargo build --offline --locked")
    assert "homekhelperd reproducibility mismatch" in runner_b
    assert "corec reproducibility mismatch" in runner_b
    assert "-p homekhelperd -p corec" in runner_b
    assert "EXPECTED_COREC_SHA256" in runner_b
    assert "ACTUAL_COREC_SHA256" in runner_b
    assert "corec_sha256=$corec_sha256" in runner_b
    assert "`corec`" in runner_b
    assert "EXPECTED_MACHINE_ID_SHA256" in runner_b
    assert "EXPECTED_IMAGE" in runner_b

    runner_status = job_block(workflow, "reproducible-independent-runner-status")
    assert "needs: [reproducible-independent-runner-a, reproducible-independent-runner-b]" in runner_status
    assert "if: always()" in runner_status
    assert "GitHub-hosted independent-runner reproducibility: VERIFIED" in runner_status
    assert "GitHub-hosted independent-runner reproducibility: FAILED" in runner_status
    assert "COREC_HASH_A" in runner_status
    assert "COREC_HASH_B" in runner_status

    remote = job_block(workflow, "reproducible-ssh-builder")
    assert "vars.HOMEKHELPER_REPRODUCIBLE_SSH_TARGET != ''" in remote
    assert "github.event_name == 'push' && github.ref == 'refs/heads/main'" in remote
    assert "github.event_name == 'schedule'" in remote
    assert "secrets.HOMEKHELPER_REPRODUCIBLE_SSH_PRIVATE_KEY" in remote
    assert "secrets.HOMEKHELPER_REPRODUCIBLE_SSH_KNOWN_HOSTS" in remote
    assert "StrictHostKeyChecking=yes" in remote
    assert "HOMEKHELPER_REPRODUCIBLE_SSH_TARGET=\"$HOMEKHELPER_REPRODUCIBLE_SSH_TARGET\"" in remote

    status = job_block(workflow, "reproducible-ssh-builder-status")
    assert "if: always()" in status
    assert "needs: [reproducible-ssh-builder]" in status
    assert "SSH_BUILDER_RESULT == skipped" in status
    assert "Optional SSH builder check: NOT CONFIGURED / NOT VERIFIED" in status
    assert "Optional SSH builder check: VERIFIED" in status

    arm64 = parsed["jobs"]["linux-aarch64-release-staging"]
    upload = next(
        step
        for step in arm64["steps"]
        if step.get("name") == "Upload ARM64 staging archive and checksum"
    )
    assert upload["uses"] == (
        "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f"
    )
    assert upload["with"]["if-no-files-found"] == "error"
    assert upload["with"]["retention-days"] == "14"
    assert len(upload["with"]["path"].splitlines()) == 2
    assert ".tar.sha256" in upload["with"]["path"]

    provenance = parsed["jobs"]["linux-aarch64-staging-provenance"]
    assert "HOMEKHELPER_ENABLE_PRIVATE_ARTIFACT_ATTESTATIONS == 'true'" in provenance["if"]
    assert "github.repository == 'DrapNard/HomeKhelper'" in provenance["if"]
    assert provenance["needs"] == ["linux-aarch64-release-staging"]
    assert provenance["permissions"] == {
        "contents": "read",
        "id-token": "write",
        "attestations": "write",
    }
    provenance_steps = provenance["steps"]
    checksum_index = next(
        index
        for index, step in enumerate(provenance_steps)
        if step.get("name") == "Validate checksum before attesting"
    )
    attest_index = next(
        index
        for index, step in enumerate(provenance_steps)
        if step.get("name") == "Attest ARM64 staging archive provenance"
    )
    assert checksum_index < attest_index
    assert provenance_steps[attest_index]["uses"] == (
        "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"
    )

    for job in parsed["jobs"].values():
        for step in job.get("steps", []):
            action = step.get("uses")
            if action:
                assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", action), action

    print(
        "CI workflow parses; serial independent-runner comparison, optional SSH check, ARM64 provenance, and action pins are valid"
    )


if __name__ == "__main__":
    main()
