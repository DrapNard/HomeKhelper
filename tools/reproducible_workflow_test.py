#!/usr/bin/env python3
"""Keep same-runner, GitHub multi-runner, and optional SSH builder evidence distinct."""

from pathlib import Path
import re
import subprocess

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

    local_gate = WORKFLOW.parents[2] / "tools/linux_ci_local.sh"
    makefile = WORKFLOW.parents[2] / "Makefile"
    makefile_text = makefile.read_text(encoding="utf-8")
    assert "linux-ci-local:" in makefile_text
    assert "tools/linux_ci_local.sh" in makefile_text
    local_plan = subprocess.run(
        ["bash", str(local_gate), "--plan"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    subprocess.run(["bash", "-n", str(local_gate)], check=True)
    for check in (
        "cargo fmt",
        "cargo clippy",
        "cargo test",
        "cargo build",
        "packaging check",
        "ARM64 signature and gate fixtures",
        "API E2E",
        "plugin-generation E2E",
        "npm ci",
        "Prettier",
        "performance",
        "reproducible-release-binaries",
        "cargo audit",
        "independent GitHub runner A/B",
        "native ARM64 runner",
    ):
        assert check.lower() in local_plan.lower(), f"local Linux gate plan omits {check}"
    for required in (
        "CARGO_BUILD_JOBS=1",
        "RUST_TEST_THREADS=1",
        "taskset -c",
        "cargo fetch --locked",
        "make reproducibility-check",
    ):
        assert required in local_gate.read_text(encoding="utf-8"), (
            f"local Linux gate does not enforce/include {required}"
        )

    reproducible_builder = WORKFLOW.parents[2] / "tools/reproducible_build_check.sh"
    reproducible_builder_text = reproducible_builder.read_text(encoding="utf-8")
    remote_build = reproducible_builder_text.split("REMOTE_BUILD", 1)[1]
    assert remote_build.index("cargo fetch --locked") < remote_build.index(
        "cargo build --offline --locked"
    ), "a fresh remote builder must fetch the locked dependency graph before its offline build"
    assert "checksummed graph in Cargo.lock" in reproducible_builder_text
    assert "no release build was produced" in reproducible_builder_text

    rust_matrix = parsed["jobs"]["rust"]["strategy"]["matrix"]["os"]
    assert rust_matrix == ["ubuntu-latest"], "default Rust CI must not start macOS jobs"
    assert any(
        step.get("run") == "python3 tools/aarch64_build_attestation_test.py"
        for step in parsed["jobs"]["rust"]["steps"]
    ), "the Linux workflow must exercise the offline ARM64 provenance gate fixtures"
    windows_job = parsed["jobs"]["windows-portability"]
    assert windows_job["runs-on"] == "windows-latest"
    assert windows_job["if"] == "vars.HOMEKHELPER_WINDOWS_CI == 'enabled'"
    for job_name, job in parsed["jobs"].items():
        if isinstance(job.get("runs-on"), str) and job["runs-on"].startswith("macos-"):
            assert job.get("if") == "vars.HOMEKHELPER_MACOS_CI == 'enabled'", (
                f"macOS CI job {job_name} must require explicit repository-variable opt-in"
            )

    macos_workflow_path = WORKFLOW.parent / "macos-native.yml"
    macos_workflow = yaml.load(
        macos_workflow_path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader
    )
    macos_jobs = macos_workflow["jobs"]
    assert macos_jobs["native-provider-unit"]["runs-on"] == "macos-latest"
    assert macos_jobs["native-provider-unit"]["if"] == "vars.HOMEKHELPER_MACOS_CI == 'enabled'"
    assert all(
        job.get("if") == "vars.HOMEKHELPER_MACOS_CI == 'enabled'"
        for job in macos_jobs.values()
        if isinstance(job.get("runs-on"), str) and job["runs-on"].startswith("macos-")
    )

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
        "CI workflow parses; macOS is opt-in, serial independent-runner comparison, optional SSH check, ARM64 provenance, and action pins are valid"
    )


if __name__ == "__main__":
    main()
