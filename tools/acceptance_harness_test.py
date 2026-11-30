#!/usr/bin/env python3
"""Exercise release-runner failure reporting without a VM or network access."""

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

browser_harness_spec = importlib.util.spec_from_file_location(
    "homekhelper_ui_browser_harness", Path(__file__).parent / "ui_browser_vm_e2e.py"
)
browser_harness = importlib.util.module_from_spec(browser_harness_spec)
browser_harness_spec.loader.exec_module(browser_harness)
select_page_target = browser_harness.select_page_target
select_any_page_target = browser_harness.select_any_page_target
page_websocket_url = browser_harness.page_websocket_url
browser_websocket_url = browser_harness.browser_websocket_url
extract_browser_websocket_url = browser_harness.extract_browser_websocket_url
chromium_failure_details = browser_harness.chromium_failure_details


SOURCE = (Path(__file__).parent / "linux_v0_acceptance.sh").read_text()
MAKEFILE = (Path(__file__).parents[1] / "Makefile").read_text()
VERIFIED_INSTALL_VM = (Path(__file__).parent / "verified_install_vm_e2e.sh").read_text()
CANDIDATE_GATE = (Path(__file__).parent / "verified_install_candidate_vm_e2e.sh").read_text()
CANDIDATE_ARTIFACT_TEST = (Path(__file__).parent / "candidate_artifact_test.sh").read_text()
CONTAINER_UI_GATE = (Path(__file__).parent / "container_ui_vm_e2e.sh").read_text()
CONTAINER_REMOVAL_UI_GATE = (
    Path(__file__).parent / "container_removal_ui_vm_e2e.sh"
).read_text()
DOCKER_VM_GATE = (Path(__file__).parent / "docker_vm_e2e.sh").read_text()
DOCKER_HUB_BROWSER_GATE = (
    Path(__file__).parent / "docker_hub_store_browser_vm_e2e.sh"
).read_text()
TPM_HOST_GATE = (Path(__file__).parent / "tpm_host_e2e.sh").read_text()
COMPOSE_STARTUP_RECOVERY_GATE = (
    Path(__file__).parent / "compose_startup_recovery_vm_e2e.sh"
).read_text()
COMPOSE_STARTUP_RECOVERY_GUEST = (
    Path(__file__).parent / "compose_startup_recovery_vm_e2e.py"
).read_text()
PODMAN_COMPOSE_MIGRATION_UI_GATE = (
    Path(__file__).parent / "podman_compose_migration_ui_vm_e2e.sh"
).read_text()
SNAPSHOT_QUIESCENCE_VM_GATE = (
    Path(__file__).parent / "snapshot_quiescence_vm_e2e.sh"
).read_text()
SNAPSHOT_QUIESCENCE_VM_GUEST = (
    Path(__file__).parent / "snapshot_quiescence_vm_e2e.py"
).read_text()
SFTP_VM_GATE = (Path(__file__).parent / "sftp_vm_e2e.sh").read_text()
EXTERNAL_FIREWALL_GATE = (Path(__file__).parent / "external_firewall_vm_e2e.sh").read_text()
CONTAINER_BROWSER_GATE = (Path(__file__).parent / "ui_browser_vm_e2e.py").read_text()
PROVISION_VM_GATE = (Path(__file__).parent / "provision_debian13_vm.sh").read_text()
OPENVSCODE_FULL_GATE = (Path(__file__).parent / "openvscode_full_vm_e2e.sh").read_text()
OPENVSCODE_RUNTIME_GATE = (Path(__file__).parent / "openvscode_runtime_vm_e2e.sh").read_text()
OPENVSCODE_VM_DRIVER = (Path(__file__).parent / "container_caddy_route_vm_e2e.sh").read_text()
OPENVSCODE_BROWSER = (Path(__file__).parent / "openvscode_browser_vm_e2e.py").read_text()
UI_BROWSER = (Path(__file__).parent / "ui_browser_vm_e2e.py").read_text()
ISOLATED_UI_DRIVER = (Path(__file__).parent / "ui_isolated_vm_e2e.py").read_text()
INSTALL_VM_GATE = (Path(__file__).parent / "install_vm_e2e.sh").read_text()
TAILNET_GATE = (Path(__file__).parent / "tailnet_vm_e2e.sh").read_text()
STORAGE_FORMAT_GATE = (Path(__file__).parent / "storage_format_vm_e2e.sh").read_text()
BACKUP_S3_GATE = (Path(__file__).parent / "backup_s3_garage_vm_e2e.sh").read_text()
TRAEFIK_GATE = (Path(__file__).parent / "traefik_vm_e2e.sh").read_text()
BUILDER_SETUP_VM_GATE = (Path(__file__).parent / "builder_setup_vm_e2e.sh").read_text()
BUILDER_SERVICE_INSTALL_GATE = (Path(__file__).parent / "builder_service_install_fixture.py").read_text()
PRIVILEGED_LIBRARY = (Path(__file__).parents[1] / "crates/homekhelper-privileged/src/lib.rs").read_text()
PASSKEY_VM_GATE = (Path(__file__).parent / "passkey_vm_e2e.sh").read_text()
PASSKEY_BROWSER_GATE = (Path(__file__).parent / "passkey_browser_vm_e2e.py").read_text()
API_SOURCE = (Path(__file__).parents[1] / "crates/homekhelper-api/src/lib.rs").read_text()
PRIVILEGED_SOURCE = (Path(__file__).parents[1] / "crates/homekhelper-privileged/src/main.rs").read_text()
PLUGIN_BUILDER_SOURCE = (
    Path(__file__).parents[1] / "crates/homekhelper-daemon/src/plugin_builder.rs"
).read_text()
DAEMON_MAIN_SOURCE = (
    Path(__file__).parents[1] / "crates/homekhelper-daemon/src/main.rs"
).read_text()
OPENVSCODE_DAEMON_SOURCE = (Path(__file__).parents[1] / "crates/homekhelper-daemon/src/openvscode.rs").read_text()
KEYCLOAK_UI_GATE = (Path(__file__).parent / "oidc_keycloak_vm_e2e.py").read_text()
KANIDM_UI_GATE = (Path(__file__).parent / "oidc_kanidm_vm_e2e.py").read_text()


def shell_function(name: str, next_comment: str) -> str:
    start = SOURCE.index(f"{name}() {{")
    return SOURCE[start:SOURCE.index(next_comment, start)]


class AcceptanceHarnessTests(unittest.TestCase):
    def test_host_tpm_e2e_rebinds_only_its_disposable_vault(self):
        temp_guard = TPM_HOST_GATE.index('case "$temp_root" in')
        imported_wrapper = TPM_HOST_GATE.index(
            'readonly imported_tpm_wrapper="$temp_root/imported/secrets/'
        )
        wrapper_move = TPM_HOST_GATE.index(
            'mv -- "$imported_tpm_wrapper" "$temp_root/imported-tpm-wrapper.unavailable"'
        )
        missing_wrapper_probe = TPM_HOST_GATE.index(
            'run_homectl secret verify integration tpm-e2e \\\n    --state-path "$imported_state"',
            wrapper_move,
        )
        rebind = TPM_HOST_GATE.index(
            'run_homectl secret recovery-tpm-rebind --state-path "$imported_state"'
        )
        verify_rebound_secrets = TPM_HOST_GATE.rindex(
            'run_homectl secret verify integration tpm-probe \\\n    --state-path "$imported_state"'
        )
        self.assertLess(temp_guard, imported_wrapper)
        self.assertLess(imported_wrapper, wrapper_move)
        self.assertLess(wrapper_move, missing_wrapper_probe)
        self.assertLess(missing_wrapper_probe, rebind)
        self.assertLess(rebind, verify_rebound_secrets)
        self.assertIn("test ! -e \"$imported_tpm_wrapper\"", TPM_HOST_GATE)
        self.assertIn("test \"$(stat -c '%a' \"$imported_tpm_wrapper\")\" = 600", TPM_HOST_GATE)
        self.assertIn("grep -F -- 'secret backend unavailable'", TPM_HOST_GATE)
        self.assertIn('printf \'%s\' "$replacement_recovery_key"', TPM_HOST_GATE)
        self.assertIn('assert_secret_not_on_disk "$secret"', TPM_HOST_GATE[rebind:])
        self.assertIn('assert_secret_not_on_disk "$probe_secret"', TPM_HOST_GATE[rebind:])

    def test_luks_recovery_browser_gate_is_exposed_with_required_credentials(self):
        target = MAKEFILE.split("luks-recovery-browser-vm-e2e:", 1)[1].split(
            "\ngeneration-vm-e2e:", 1
        )[0]
        wrapper = (Path(__file__).parent / "luks_recovery_browser_vm_e2e.sh").read_text()
        self.assertIn("luks-recovery-browser-vm-e2e", MAKEFILE.splitlines()[0])
        self.assertIn('"$$HOMEKHELPER_EXPECTED_DAEMON_SHA256"', target)
        self.assertIn('"$$HOMEKHELPER_VM_ROOT"', target)
        self.assertIn("tools/luks_recovery_browser_vm_e2e.sh", target)
        self.assertIn('readonly ssh_target=\'root@127.0.0.1\'', wrapper)
        self.assertIn(
            'readonly password_file="${HOMEKHELPER_UI_PASSWORD_FILE:-$vm_root/.integration-admin-password}"',
            wrapper,
        )
        self.assertIn('StrictHostKeyChecking=yes', wrapper)
        self.assertIn('python3 luks_recovery_browser_vm_e2e.py', wrapper)
        self.assertIn('rm -rf -- \'$remote_dir\'', wrapper)
        self.assertLess(
            wrapper.index("temporary_remote_dir=true"),
            wrapper.index("mkdir --mode 0700 -- '$remote_dir'"),
        )
        self.assertIn("$remote_dir/.owner", wrapper)

    def test_container_removal_gate_matches_exact_signed_debug_or_release_daemon(self):
        verification = CONTAINER_REMOVAL_UI_GATE.index(
            'candidate_artifact.sh" verify "$candidate_directory"'
        )
        daemon_match = CONTAINER_REMOVAL_UI_GATE.index(
            "for artifact_path in target/release/homekhelperd target/debug/homekhelperd"
        )
        self.assertLess(verification, daemon_match)
        self.assertIn("installed_daemon_digest", CONTAINER_REMOVAL_UI_GATE)
        self.assertIn('artifact_digest == "$installed_daemon_digest"', CONTAINER_REMOVAL_UI_GATE)
        self.assertIn('candidate_daemon_digest == "$installed_daemon_digest"', CONTAINER_REMOVAL_UI_GATE)
        self.assertIn('-- "$candidate_daemon_path" > "$candidate_daemon"', CONTAINER_REMOVAL_UI_GATE)
        self.assertIn('sha256sum -- "$candidate_daemon"', CONTAINER_REMOVAL_UI_GATE)
        self.assertIn('/proc/$pid/exe', CONTAINER_REMOVAL_UI_GATE)

    def test_docker_gate_reuses_only_preformatted_btrfs_device_or_guest_loop_image(self):
        setup = DOCKER_VM_GATE.split(
            "# Use the already-mounted, explicitly provisioned QCOW2 Btrfs scratch disk", 1
        )[1].split(
            "# This image and container live only in the disposable test VM.", 1
        )[0]
        device_branch = setup.split('if [ -n "$btrfs_vm_device" ]; then', 1)[1].split(
            "elif findmnt --mountpoint", 1
        )[0]
        self.assertIn('test "$btrfs_vm_device" = /dev/vdb', device_branch)
        self.assertIn('test -b "$btrfs_vm_device"', device_branch)
        self.assertIn(
            '$(blkid --match-tag TYPE --output value "$btrfs_vm_device")" = btrfs',
            device_branch,
        )
        self.assertIn(
            'readonly managed_volume_subvolume_path="/var/lib/$managed_volume_subvolume_name"',
            DOCKER_VM_GATE,
        )
        self.assertIn('btrfs subvolume create "$managed_volume_subvolume_path"', device_branch)
        self.assertIn('managed_volume_subvolume_owned=true', device_branch)
        self.assertIn(
            'mount -t btrfs -o "subvol=$managed_volume_subvolume_name,nosuid,nodev"',
            device_branch,
        )
        self.assertNotIn("mkfs.btrfs", device_branch)

        loop_fallback = setup.split("else\n", 1)[1]
        self.assertIn('managed_volume_image_owned=true', loop_fallback)
        self.assertIn('mkfs.btrfs --force "$btrfs_image"', loop_fallback)
        self.assertIn('mount -o loop "$btrfs_image" "$managed_volume_root"', loop_fallback)
        self.assertIn("runtime_id=$(docker inspect --format '{{.Id}}' \"$id\")", DOCKER_VM_GATE)
        self.assertIn('"ExecStop=/usr/bin/docker stop --time 10 $runtime_id"', DOCKER_VM_GATE)
        self.assertIn(
            "step() {\n  printf 'Docker VM E2E: %s\\n' \"$*\"\n}", DOCKER_VM_GATE
        )
        self.assertIn("step 'backup and restore one shared Docker volume", DOCKER_VM_GATE)

    def test_live_docker_hub_gate_skips_ready_vm_packages_and_rejects_non_https_apt(self):
        prerequisites = DOCKER_HUB_BROWSER_GATE.split("else\n  missing_prerequisite=false", 1)[1]
        self.assertIn("python3 -c 'import selenium'", prerequisites)
        self.assertIn('if [[ $missing_prerequisite == true ]]; then', prerequisites)
        self.assertIn("https://*) ;;", prerequisites)
        self.assertIn("Refusing package install because APT source is not HTTPS", prerequisites)
        self.assertIn("no sources were found", prerequisites)
        self.assertIn("cleanup_guest_live", DOCKER_HUB_BROWSER_GATE)
        self.assertIn("openssl rand -hex 32 | tr -d '\\n'", DOCKER_HUB_BROWSER_GATE)

    def test_luks_recovery_browser_assertion_is_scoped_to_its_form(self):
        self.assertIn(
            "form.querySelectorAll('.luks-recovery-fields input')",
            CONTAINER_BROWSER_GATE,
        )
        self.assertNotIn(
            "document.querySelectorAll('.luks-recovery-fields input')",
            CONTAINER_BROWSER_GATE,
        )

    def test_invalid_boot_secret_reference_uses_native_constraint_validation(self):
        scenario = CONTAINER_BROWSER_GATE.split(
            "secretKey.value = 'invalid reference';", 1
        )[1].split("await setBootEnable();", 1)[0]
        self.assertIn("secretKey.validity.patternMismatch", scenario)
        self.assertIn("|| bootForm.checkValidity()", scenario)
        self.assertIn("bootForm.requestSubmit()", scenario)
        self.assertIn("calls.length !== bootCallsBefore", scenario)
        self.assertNotIn("invalid boot SecretStore reference rejection did not render", scenario)

    def test_luks_recovery_count_excludes_later_boot_unlock_calls(self):
        self.assertIn(
            "allThreeActionsElevated: calls.slice(before, before + 3).length === 3",
            CONTAINER_BROWSER_GATE,
        )

    def test_luks_recovery_expected_confirmations_include_boot_unlock_actions(self):
        self.assertIn(
            '"enable_boot_unlock",\n                    "disable_boot_unlock",',
            CONTAINER_BROWSER_GATE,
        )
        self.assertIn(
            '"ENABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media",',
            CONTAINER_BROWSER_GATE,
        )
        self.assertIn(
            '"DISABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media",',
            CONTAINER_BROWSER_GATE,
        )

    def test_browser_fixture_cleanup_requires_csrf_and_confirms_absence(self):
        self.assertIn(
            "sessionStorage.getItem('homekhelper.csrf') || activeSession.csrf_token",
            CONTAINER_BROWSER_GATE,
        )
        self.assertIn("could not remove old browser-e2e user fixture", CONTAINER_BROWSER_GATE)
        self.assertIn("could not remove old browser-e2e group fixture", CONTAINER_BROWSER_GATE)
        self.assertIn(
            "browser-e2e user/group fixtures remained after pre-run cleanup",
            CONTAINER_BROWSER_GATE,
        )

    def test_management_workspace_gate_waits_for_all_contribution_cards(self):
        self.assertIn(
            "await waitFor(() => pages.every(([, item]) =>",
            CONTAINER_BROWSER_GATE,
        )
        self.assertIn(
            "management workspace cards to finish rendering",
            CONTAINER_BROWSER_GATE,
        )

    def test_sftp_gate_covers_committed_rename_ack_loss_and_process_restart(self):
        scenario = SFTP_VM_GATE.split(
            "# Suppress the successful STATUS response to the final atomic rename", 1
        )[1].split("# Lose the successful response to a real MKDIR", 1)[0]
        self.assertIn("rename-response-loss", scenario)
        self.assertIn("server has\n# committed it", scenario)
        self.assertIn("restart_daemon KILL", scenario)
        self.assertIn("durable journal must validate the", scenario)
        self.assertIn("signed immutable version", scenario)
        self.assertIn('json.load(sys.stdin)["remote_path"]', scenario)
        self.assertIn("version-*", scenario)
        self.assertIn(".homekhelper-staging-*", scenario)
        self.assertIn(
            "request_id == response_id and status_code == 0 and names is not None",
            SFTP_VM_GATE,
        )
        self.assertIn(
            "old_path.startswith(upload_root.rstrip('/') + '/.homekhelper-staging-')",
            SFTP_VM_GATE,
        )
        self.assertIn(
            "new_path.startswith(upload_root.rstrip('/') + '/version-')",
            SFTP_VM_GATE,
        )
        self.assertIn('published_path="$upload_root/$published_version"', scenario)
        self.assertIn(')" = "$published_path"', scenario)
        self.assertIn('test "$(cat "$foreign_archive/sentinel.txt")"', scenario)
        self.assertIn('test "$(cat "$foreign_stage/sentinel.txt")"', scenario)
        self.assertEqual(scenario.count('wc -l)" -eq 3'), 2)
        self.assertIn("= '[]'", scenario)
        self.assertIn('test -f "$published_path/.homekhelper-manifest.json"', scenario)
        self.assertIn("SFTP restart recovery left a known staging directory behind", scenario)

        makefile = (Path(__file__).parents[1] / "Makefile").read_text()
        self.assertIn("sftp-vm-e2e:", makefile)
        self.assertIn("node tools/sftp_backup_recovery_ui_test.mjs", makefile)
        self.assertIn("node tools/s3_backup_recovery_ui_test.mjs", makefile)
        docs = (Path(__file__).parents[1] / "docs/operations/sftp-backup.md").read_text()
        self.assertIn("lost final-rename acknowledgement", docs)
        self.assertIn("process-kill restart", docs)

    def test_compose_startup_recovery_gate_is_signed_offline_and_guest_local(self):
        self.assertIn("HOMEKHELPER_RUN_COMPOSE_STARTUP_RECOVERY_VM_E2E", COMPOSE_STARTUP_RECOVERY_GATE)
        self.assertIn('[[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]]', COMPOSE_STARTUP_RECOVERY_GATE)
        self.assertIn('HOMEKHELPER_VM_OFFLINE=1', COMPOSE_STARTUP_RECOVERY_GATE)
        self.assertIn('candidate_artifact.sh" verify "$candidate_directory"', COMPOSE_STARTUP_RECOVERY_GATE)
        self.assertIn('HOMEKHELPER_RUN_COMPOSE_STARTUP_RECOVERY_VM_E2E=1', COMPOSE_STARTUP_RECOVERY_GATE)
        self.assertIn("homekhelperd.service", COMPOSE_STARTUP_RECOVERY_GATE)

        guest = COMPOSE_STARTUP_RECOVERY_GUEST
        self.assertIn('"qemu", "kvm"', guest)
        self.assertIn('"--network", "none"', guest)
        self.assertIn('"podman", "image", "inspect"', guest)
        self.assertNotRegex(guest, r'(?m)^\s*command\(\["podman", "pull"')
        self.assertIn('"phase": "staging"', guest)
        self.assertIn('"--signal=SIGKILL"', guest)
        self.assertIn('"--kill-whom=main"', guest)
        self.assertIn('"homekhelper-privileged.service"', guest)
        self.assertIn('current_id != fixture_ids[name] or running != "true"', guest)
        self.assertIn("status < 200 or status >= 300", guest)
        self.assertIn('if runtime_id(name) == expected_id', guest)
        self.assertIn('Failure artifacts preserved for review', guest)

        makefile = (Path(__file__).parents[1] / "Makefile").read_text()
        self.assertIn("compose-startup-recovery-vm-e2e:", makefile)
        acceptance = (Path(__file__).parent / "linux_v0_acceptance.sh").read_text()
        self.assertIn("make compose-startup-recovery-vm-e2e", acceptance)
        docs = (Path(__file__).parents[1] / "docs/operations/linux-v0-acceptance.md").read_text()
        self.assertIn("Compose daemon-crash recovery", docs)
        self.assertIn("published volume copies", docs)

    def test_snapshot_quiescence_vm_gate_is_signed_exact_and_guest_btrfs_only(self):
        gate = SNAPSHOT_QUIESCENCE_VM_GATE
        guest = SNAPSHOT_QUIESCENCE_VM_GUEST
        self.assertIn("HOMEKHELPER_RUN_SNAPSHOT_QUIESCENCE_VM_E2E", gate)
        self.assertIn('candidate_artifact.sh" verify "$candidate_directory"', gate)
        self.assertIn('git -C "$project_root" rev-parse HEAD', gate)
        self.assertIn("candidate signed worktree inventory does not exactly match this checkout", gate)
        self.assertIn("HOMEKHELPER_SNAPSHOT_VM_FIXTURE_ROOT", gate)
        self.assertIn("HOMEKHELPER_SNAPSHOT_VM_SYSTEM_IMAGE", gate)
        self.assertIn("HOMEKHELPER_SNAPSHOT_VM_DATA_IMAGE", gate)
        self.assertIn("HOMEKHELPER_SNAPSHOT_VM_KNOWN_HOSTS", gate)
        self.assertIn("HOMEKHELPER_SNAPSHOT_VM_SSH_KEY", gate)
        self.assertIn("HOMEKHELPER_SNAPSHOT_VM_SSH_PORT", gate)
        self.assertIn("/var/tmp/homekhelper-runtime-cc6efc0-btrfs-20261126", gate)
        self.assertIn("qemu-img create --quiet -f qcow2 -F qcow2 -b", gate)
        self.assertIn("qemu-img check --", gate)
        self.assertIn("-smp 1", gate)
        self.assertIn("restrict=on,hostfwd=tcp:127.0.0.1:", gate)
        self.assertNotRegex(gate, r"(?m)^\s*(mkfs|parted|fdisk|wipefs)\b")
        self.assertNotRegex(guest, r'(?m)^\s*command\(\["podman", "pull"')
        self.assertIn('source.startswith("/dev/vdb")', guest)
        self.assertIn('"docker.io/library/busybox:1.36.1"', guest)
        self.assertIn('"docker.io/library/nginx:1.27.2-alpine"', guest)
        self.assertIn('neither pinned BusyBox nor Nginx test image is already cached', guest)
        self.assertIn('"--network",\n                "none"', guest)
        self.assertIn('"--stop-signal",\n                "SIGTERM"', guest)
        self.assertIn('timeout=145,', guest)
        self.assertEqual(len(re.findall(r'command\(\s*\[\s*"podman",\s*"create"', guest)), 1)
        self.assertEqual(len(re.findall(r'command\(\["podman",\s*"start"', guest)), 1)
        self.assertEqual(len(re.findall(r'command\(\["podman",\s*"rm",\s*"--force"', guest)), 1)
        self.assertNotIn("mkfs.", guest)
        self.assertNotIn("apt-get", guest)
        self.assertIn('"quiesce_runtime": "podman"', guest)
        self.assertIn('journal.get("runtime") == "podman"', guest)
        self.assertIn('str(journal.get("runtime_id", "")).lower() == runtime_id', guest)
        self.assertIn("def response_reports_snapshot_success(output: str)", guest)
        self.assertNotIn("request_process.returncode == 0 or", guest)
        self.assertIn('"--kill-whom=all"', guest)
        self.assertIn('"--signal=SIGKILL"', guest)
        self.assertIn("systemd restart and exact-ID workload recovery", guest)
        self.assertIn("refusing to clean up a replacement Podman container", guest)
        self.assertNotIn("-no-reboot", gate)
        self.assertIn("-device VGA", gate)
        self.assertIn('"VGA"]', gate)

        makefile = (Path(__file__).parents[1] / "Makefile").read_text()
        self.assertIn("snapshot-quiescence-vm-e2e:", makefile)
        docs = (Path(__file__).parents[1] / "docs/operations/linux-v0-acceptance.md").read_text()
        self.assertIn("Snapshot-helper SIGKILL recovery", docs)

    def test_podman_compose_migration_gate_binds_candidate_to_exact_worktree(self):
        gate = PODMAN_COMPOSE_MIGRATION_UI_GATE
        self.assertIn('candidate_artifact.sh" verify "$candidate_directory"', gate)
        self.assertIn("verify_candidate_worktree() {", gate)
        self.assertIn('candidate_directory/worktree.txt', gate)
        self.assertIn("signed candidate worktree inventory does not exactly match this checkout", gate)
        self.assertEqual(gate.count("verify_candidate_worktree\n"), 2)
        self.assertIn('git_bytes("status", "--porcelain=v1", "-z", "--untracked-files=all")', gate)
        self.assertIn('hashlib.sha256(path.read_bytes()).hexdigest()', gate)

    def _create_signed_archive_only_candidate(self, candidate: Path) -> bytes:
        payloads = {
            "target/debug/homekhelperd": b"signed archive-only daemon fixture\n",
            "target/debug/homekhelper-privileged": b"helper fixture\n",
            "target/debug/homekhelper-webdav": b"webdav fixture\n",
            "target/debug/homekhelper-generation-resolver": b"resolver fixture\n",
            "target/debug/homekhelper-buildd": b"builder fixture\n",
            "target/debug/homectl": b"cli fixture\n",
            "target/debug/corec": b"compiler fixture\n",
            "target/release/homekhelperd": b"release daemon fixture\n",
            "web/index.html": b"<!doctype html>\n",
            "web/app.js": b"export {};\n",
            "web/style.css": b"body {}\n",
            "web/favicon.svg": b"<svg xmlns='http://www.w3.org/2000/svg'/>\n",
        }
        daemon_bytes = payloads["target/debug/homekhelperd"]
        archive_path = candidate / "candidate-artifact.tar"
        with tempfile.TemporaryDirectory() as staging:
            staging_path = Path(staging)
            for relative_path, data in payloads.items():
                path = staging_path / relative_path
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            archived = subprocess.run(
                ["tar", "--create", "--file", str(archive_path), *payloads],
                cwd=staging_path,
                capture_output=True,
                text=True,
            )
            self.assertEqual(archived.returncode, 0, archived.stderr)

        inventory = "".join(
            f"{hashlib.sha256(data).hexdigest()}  {relative_path}\n"
            for relative_path, data in payloads.items()
            if relative_path.startswith("target/")
        )
        (candidate / "artifacts.sha256").write_text(inventory)
        package_digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        (candidate / "candidate-package.sha256").write_text(
            f"{package_digest}  candidate-artifact.tar\n"
        )
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            text=True,
            cwd=Path(__file__).parents[1],
        ).strip()
        (candidate / "candidate-artifact.manifest").write_text(
            "format homekhelper-candidate-v1\n"
            f"commit {commit}\n"
            "source-artifact-digests\n"
            f"{inventory}"
            "signed-package-digest\n"
            f"{package_digest}  candidate-artifact.tar\n"
        )
        private_key = candidate / ".candidate-test-key.pem"
        public_key = candidate / "candidate-artifact.pub.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(private_key), "-pubout", "-out", str(public_key)],
            check=True,
            capture_output=True,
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
                str(candidate / "candidate-artifact.manifest"),
                "-out",
                str(candidate / "candidate-artifact.sig"),
            ],
            check=True,
            capture_output=True,
        )
        private_key.unlink()
        return daemon_bytes

    def _run_ui_preflight(
        self,
        candidate: Path,
        temporary_root: Path,
        *,
        available_kib: int,
        fail_second_daemon_extract: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        vm_root = temporary_root / "vm"
        vm_root.mkdir(parents=True)
        (vm_root / "id_ed25519").write_text("test key fixture\n")
        (vm_root / "known_hosts").write_text("[127.0.0.1]:2222 ssh-ed25519 fixture\n")
        temporary_directory = temporary_root / "tmp"
        temporary_directory.mkdir()
        fake_bin = temporary_root / "bin"
        fake_bin.mkdir()
        ssh = fake_bin / "ssh"
        ssh.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "remote_command=\"${!#}\"\n"
            "if [[ $remote_command == *systemd-detect-virt* ]]; then\n"
            "  printf '%s\\n' 'kvm debian 13 chromium-ready'\n"
            "elif [[ $remote_command == *'df -Pk /tmp'* ]]; then\n"
            "  printf '%s\\n' \"$UI_PREFLIGHT_AVAILABLE_BYTES\"\n"
            "else\n"
            "  printf 'unexpected non-read-only SSH command: %s\\n' \"$remote_command\" >&2\n"
            "  exit 91\n"
            "fi\n"
        )
        ssh.chmod(0o755)
        env = dict(os.environ)
        env.update(
            {
                "HOMEKHELPER_UI_VM_PREFLIGHT": "1",
                "HOMEKHELPER_SIGNED_CANDIDATE_DIR": str(candidate),
                "HOMEKHELPER_VM_ROOT": str(vm_root),
                "HOMEKHELPER_VM_SSH_PORT": "2222",
                "HOMEKHELPER_VM_KNOWN_HOSTS": str(vm_root / "known_hosts"),
                "HOMEKHELPER_VM_SSH_KEY": str(vm_root / "id_ed25519"),
                "PATH": f"{fake_bin}:{os.environ['PATH']}",
                "TMPDIR": str(temporary_directory),
                "UI_PREFLIGHT_AVAILABLE_BYTES": str(available_kib * 1024),
            }
        )
        if fail_second_daemon_extract:
            tar = fake_bin / "tar"
            real_tar = Path("/usr/bin/tar")
            state = temporary_root / "daemon-extract-count"
            tar.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "arguments=\" $* \"\n"
                "if [[ $arguments == *' target/debug/homekhelperd '* && $arguments == *' --extract '* && $arguments == *' --to-stdout '* ]]; then\n"
                f"  count=$(cat {shlex.quote(str(state))} 2>/dev/null || printf 0)\n"
                "  count=$((count + 1))\n"
                f"  printf '%s\\n' \"$count\" > {shlex.quote(str(state))}\n"
                "  if (( count > 1 )); then exit 92; fi\n"
                "fi\n"
                f"exec {shlex.quote(str(real_tar))} \"$@\"\n"
            )
            tar.chmod(0o755)
        result = subprocess.run(
            ["bash", str(Path(__file__).parent / "ui_vm_e2e.sh")],
            cwd=Path(__file__).parents[1],
            env=env,
            capture_output=True,
            text=True,
        )
        return result

    def test_ui_preflight_accepts_signed_archive_only_candidate_and_cleans_temp_daemon(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            candidate = root / "candidate"
            candidate.mkdir()
            daemon_bytes = self._create_signed_archive_only_candidate(candidate)
            self.assertFalse((candidate / "target/debug/homekhelperd").exists())
            required_free_bytes = len(daemon_bytes) + 104857600
            available_kib = (required_free_bytes + 1023) // 1024

            result = self._run_ui_preflight(
                candidate,
                root,
                available_kib=available_kib,
            )

            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertIn("candidate signature and payload digests verify", result.stdout)
            self.assertIn(
                f"signed candidate daemon extracted and digest verified ({len(daemon_bytes)} bytes)",
                result.stdout,
            )
            self.assertIn("guest /tmp has room for the candidate daemon", result.stdout)
            self.assertIn("Preflight passed", result.stdout)
            self.assertEqual(list((root / "tmp").iterdir()), [])

    def test_ui_preflight_archive_extraction_error_cleans_private_stage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            candidate = root / "candidate"
            candidate.mkdir()
            self._create_signed_archive_only_candidate(candidate)

            result = self._run_ui_preflight(
                candidate,
                root,
                available_kib=500_000,
                fail_second_daemon_extract=True,
            )

            self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
            self.assertIn("signed candidate archive does not contain a readable debug daemon", result.stderr)
            self.assertIn("Preflight failed", result.stderr)
            self.assertEqual(list((root / "tmp").iterdir()), [])

    def test_ui_preflight_capacity_gate_accounts_for_extracted_archive_daemon_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            candidate = root / "candidate"
            candidate.mkdir()
            daemon_bytes = self._create_signed_archive_only_candidate(candidate)

            result = self._run_ui_preflight(
                candidate,
                root,
                available_kib=102400,
            )

            self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
            self.assertIn(
                f"guest /tmp free space is insufficient or could not be read (daemon={len(daemon_bytes)} bytes, available=104857600)",
                result.stderr,
            )
            self.assertIn("Preflight failed", result.stderr)
            self.assertEqual(list((root / "tmp").iterdir()), [])

    def test_ui_preflight_rejects_tampered_candidate_signature_without_temp_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            candidate = root / "candidate"
            candidate.mkdir()
            self._create_signed_archive_only_candidate(candidate)
            signature = candidate / "candidate-artifact.sig"
            signature.write_bytes(signature.read_bytes() + b"tampered")

            result = self._run_ui_preflight(
                candidate,
                root,
                available_kib=500_000,
            )

            self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
            self.assertIn("candidate signature or payload digest verification failed", result.stderr)
            self.assertNotIn("guest /tmp has room", result.stdout)
            self.assertEqual(list((root / "tmp").iterdir()), [])

    def test_isolated_ui_browser_uses_the_temporary_daemon_backup_root(self) -> None:
        self.assertIn('HOMEKHELPER_STATE_PATH=str(root / "state.db")', ISOLATED_UI_DRIVER)
        self.assertIn('HOMEKHELPER_UI_BACKUP_ROOT=str(root / "data" / "backups")', ISOLATED_UI_DRIVER)
        self.assertIn("previous_argv = sys.argv", ISOLATED_UI_DRIVER)
        self.assertIn("sys.argv = [str(browser_test)]", ISOLATED_UI_DRIVER)
        self.assertIn("sys.argv = previous_argv", ISOLATED_UI_DRIVER)
        self.assertIn(
            'os.environ.get("HOMEKHELPER_UI_BACKUP_ROOT", "/var/lib/homekhelper/data/backups")',
            UI_BROWSER,
        )

    def test_passkey_guest_requires_exact_unprivileged_service_identity(self) -> None:
        self.assertIn(
            "useradd --system --gid homekhelper --home-dir /nonexistent "
            "--shell /usr/sbin/nologin homekhelper",
            PASSKEY_VM_GATE,
        )
        self.assertIn("account_uid -ge 1 && $account_uid -le 999", PASSKEY_VM_GATE)
        self.assertIn('account_gid == "$service_gid"', PASSKEY_VM_GATE)
        self.assertIn(
            "account_home == /nonexistent && $account_shell == /usr/sbin/nologin",
            PASSKEY_VM_GATE,
        )
        self.assertIn("groupadd --system homekhelper", PASSKEY_VM_GATE)

    def test_passkey_browser_recovery_can_use_verified_signed_candidate_binaries(self) -> None:
        self.assertIn("HOMEKHELPER_SIGNED_CANDIDATE_DIR", PASSKEY_VM_GATE)
        self.assertIn('candidate_artifact.sh" verify "$candidate_directory"', PASSKEY_VM_GATE)
        self.assertIn('candidate_commit == "$(git -C "$source_root" rev-parse HEAD)"', PASSKEY_VM_GATE)
        self.assertIn('artifact_path="target/debug/$binary"', PASSKEY_VM_GATE)
        self.assertIn('sha256sum --check --status', PASSKEY_VM_GATE)
        self.assertIn('chmod 0700 "$extracted_binary"', PASSKEY_VM_GATE)
        self.assertIn(
            "rm -f -- /tmp/homekhelperd /tmp/homectl /tmp/ui_browser_vm_e2e.py /tmp/passkey_browser_vm_e2e.py",
            PASSKEY_VM_GATE,
        )
        self.assertIn("trap cleanup EXIT", PASSKEY_VM_GATE)
        self.assertIn("Running passkey and browser-recovery flow against signed candidate", PASSKEY_VM_GATE)

    def test_passkey_https_proxy_preserves_nonstandard_origin_port(self) -> None:
        self.assertIn("proxy_set_header Host \\$http_host;", PASSKEY_VM_GATE)
        self.assertNotIn("proxy_set_header Host \\$host;", PASSKEY_VM_GATE)

    def test_passkey_browser_elevation_uses_visible_settings_ui(self) -> None:
        self.assertIn("document.querySelector('#login-form').requestSubmit()", PASSKEY_BROWSER_GATE)
        self.assertIn("document.querySelector('[data-action=\"settings\"]').click()", PASSKEY_BROWSER_GATE)
        self.assertIn("hostAccessForm.requestSubmit()", PASSKEY_BROWSER_GATE)
        self.assertIn("hostAccessForm.elements.acknowledged.checked = true", PASSKEY_BROWSER_GATE)
        self.assertIn("hostAccessForm.checkValidity()", PASSKEY_BROWSER_GATE)
        self.assertIn("headers: {{'x-csrf-token': browserSessionCsrf}}", PASSKEY_BROWSER_GATE)
        self.assertIn("hostAccessDialog.open", PASSKEY_BROWSER_GATE)
        self.assertNotIn("renderHostFilesystemElevation(elevationRoot)", PASSKEY_BROWSER_GATE)

    def test_failed_container_replacement_keeps_original_container(self) -> None:
        self.assertIn(
            "Boolean(restoredId && restoredId === beforeRollbackId)",
            CONTAINER_BROWSER_GATE,
        )

    def test_container_stack_browser_uses_current_networks_form_control(self) -> None:
        app = (Path(__file__).parents[1] / "web/app.js").read_text()
        self.assertIn("managerTextField('Network names', 'networks'", app)
        self.assertIn("stackForm.elements.networks.value", CONTAINER_BROWSER_GATE)
        self.assertIn("editStackForm.elements.networks.value", CONTAINER_BROWSER_GATE)
        self.assertIn("stackForm.elements.networks.value = editedNetwork", CONTAINER_BROWSER_GATE)
        self.assertIn("editedStackRecord?.networks?.length === 1", CONTAINER_BROWSER_GATE)
        self.assertIn("REMOVE NETWORKS ${{editedNetwork}}", CONTAINER_BROWSER_GATE)
        self.assertNotIn(".elements.network.value", CONTAINER_BROWSER_GATE)

    def test_provisioner_ssh_probes_do_not_consume_caller_stdin(self) -> None:
        self.assertIn("root@127.0.0.1 true 2>/dev/null </dev/null; then", PROVISION_VM_GATE)
        self.assertIn("root@127.0.0.1 'shutdown -h now' </dev/null || true", PROVISION_VM_GATE)

    def test_openvscode_guest_dashboard_curl_uses_local_route_resolution(self) -> None:
        self.assertEqual(
            OPENVSCODE_FULL_GATE.count(
                '--resolve "dashboard.homekhelper.test:$caddy_port:127.0.0.1"'
            ),
            3,
        )

    def test_openvscode_guest_uses_loopback_caddy_probe_and_imported_include(self) -> None:
        self.assertIn(
            'readonly caddy_port="${HOMEKHELPER_OPENVSCODE_E2E_CADDY_PORT:-8443}"',
            OPENVSCODE_FULL_GATE,
        )
        self.assertIn('for port in "$caddy_port" 18080 39001 39002; do', OPENVSCODE_FULL_GATE)
        self.assertIn('127.0.0.1:18080 {', OPENVSCODE_FULL_GATE)
        self.assertIn('import /etc/caddy/Caddyfile.d/homekhelper.caddy', OPENVSCODE_FULL_GATE)
        self.assertIn('cat > "$caddy_include" <<CADDY', OPENVSCODE_FULL_GATE)
        self.assertIn('chmod 0644 "$caddyfile" "$caddy_include"', OPENVSCODE_FULL_GATE)
        self.assertIn('https://dashboard.homekhelper.test:$caddy_port {', OPENVSCODE_FULL_GATE)
        self.assertIn('https://*.editor.homekhelper.test:$caddy_port {', OPENVSCODE_FULL_GATE)
        self.assertIn('cp --preserve=mode,ownership,timestamps -- "$caddy_include_backup" "$caddy_include"', OPENVSCODE_FULL_GATE)
        self.assertIn('systemctl reset-failed caddy.service || true', OPENVSCODE_FULL_GATE)
        self.assertIn('Local Chromium mode requires PUBLIC_PORT to match CADDY_PORT.', OPENVSCODE_FULL_GATE)

    def test_openvscode_browser_prerequisites_precede_guest_service_mutation(self) -> None:
        password_check = OPENVSCODE_FULL_GATE.index(
            ': "${HOMEKHELPER_OPENVSCODE_E2E_PASSWORD:'
        )
        browser_check = OPENVSCODE_FULL_GATE.index('test -s /tmp/openvscode_browser_vm_e2e.py')
        caddy_backup = OPENVSCODE_FULL_GATE.index('cp --preserve=mode,ownership,timestamps -- "$caddyfile"')
        self.assertLess(password_check, caddy_backup)
        self.assertLess(browser_check, caddy_backup)
        self.assertIn("readonly browser_helper='/tmp/ui_browser_vm_e2e.py'", OPENVSCODE_FULL_GATE)
        self.assertIn('python3 -c \'import sys; sys.path.insert(0, "/tmp"); import openvscode_browser_vm_e2e, ui_browser_vm_e2e\'', OPENVSCODE_FULL_GATE)

    def test_openvscode_guest_uses_staged_browser_harness_basename(self) -> None:
        self.assertIn(
            "tools/openvscode_browser_vm_e2e.py tools/ui_browser_vm_e2e.py \\",
            OPENVSCODE_VM_DRIVER,
        )
        self.assertIn(
            "python3 /tmp/openvscode_browser_vm_e2e.py",
            OPENVSCODE_FULL_GATE,
        )
        self.assertIn("test -s /tmp/openvscode_browser_vm_e2e.py", OPENVSCODE_FULL_GATE)
        self.assertNotIn(
            "python3 /tmp/homekhelper-openvscode-browser-vm-e2e.py",
            OPENVSCODE_FULL_GATE,
        )

    def test_openvscode_full_browser_gate_restores_caddy_after_ui_cleanup(self) -> None:
        install_caddy = OPENVSCODE_VM_DRIVER.index(
            "apt-get -o DPkg::Lock::Timeout=300 install --yes --quiet caddy"
        )
        full_browser_gate = OPENVSCODE_VM_DRIVER.index(
            "Starting guest OpenVSCode test"
        )
        self.assertLess(install_caddy, full_browser_gate)
        self.assertIn("test -f /etc/caddy/Caddyfile", OPENVSCODE_VM_DRIVER)
        self.assertIn("test ! -L /etc/caddy/Caddyfile", OPENVSCODE_VM_DRIVER)

    def test_openvscode_runtime_gate_stages_its_inspection_dependency(self) -> None:
        stage_runtime_inspector = OPENVSCODE_VM_DRIVER.index(
            "tools/openvscode_runtime_inspect.py"
        )
        run_runtime_gate = OPENVSCODE_VM_DRIVER.index(
            "HOMEKHELPER_OPENVSCODE_E2E_RUNTIME=docker bash /tmp/homekhelper-openvscode-runtime-vm-e2e.sh"
        )
        self.assertLess(stage_runtime_inspector, run_runtime_gate)
        self.assertIn(
            "/tmp/homekhelper-openvscode-fixture/openvscode_runtime_inspect.py",
            OPENVSCODE_VM_DRIVER,
        )

    def test_openvscode_browser_failure_reports_sanitized_transport_trace(self) -> None:
        self.assertLess(
            OPENVSCODE_BROWSER.index('devtools.command("Network.enable")'),
            OPENVSCODE_BROWSER.index("fetch('/api/v1/openvscode/sessions'"),
        )
        self.assertIn("sanitized browser request trace=", OPENVSCODE_BROWSER)
        self.assertIn("line_buffering=True", OPENVSCODE_BROWSER)
        self.assertIn("deadline = time.monotonic() + 75", OPENVSCODE_BROWSER)
        self.assertIn("editor_network=", OPENVSCODE_BROWSER)
        self.assertIn("Never log headers", UI_BROWSER)
        self.assertIn('"corsErrorStatus"', UI_BROWSER)
        self.assertIn('response_url = response_data.get("url")', UI_BROWSER)

    def test_openvscode_idle_gate_tracks_exact_cdp_socket_lifecycle(self) -> None:
        self.assertIn('Network.webSocketClosed', UI_BROWSER)
        self.assertIn('Target.setAutoAttach', OPENVSCODE_BROWSER)
        self.assertIn('waitForDebuggerOnStart=True', OPENVSCODE_BROWSER)
        self.assertIn('attached_target_types.intersection', OPENVSCODE_BROWSER)
        self.assertIn('"iframe", "worker", "shared_worker", "service_worker"', OPENVSCODE_BROWSER)
        self.assertIn('no live editor-host WebSocket appeared on an attached iframe/worker target', OPENVSCODE_BROWSER)
        self.assertIn('sanitized_websocket_closures=', OPENVSCODE_BROWSER)
        self.assertIn('reason_present: event.reason.length > 0', UI_BROWSER)
        self.assertNotIn('event.reason,', UI_BROWSER)
        self.assertIn('"Target.attachedToTarget"', UI_BROWSER)
        self.assertIn('("Network.enable", target_session, {})', UI_BROWSER)
        self.assertIn('("Runtime.runIfWaitingForDebugger", target_session, {})', UI_BROWSER)
        self.assertIn('pending_method,', UI_BROWSER)
        self.assertIn('**pending_params,', UI_BROWSER)
        self.assertIn('f"{target_session}:{request_id}"', UI_BROWSER)
        self.assertIn('"handshake_status": None', UI_BROWSER)
        self.assertIn('connection["closed"] = True', UI_BROWSER)
        self.assertIn('connection["frame_error"] = True', UI_BROWSER)
        self.assertIn('connection["close_code"] = int.from_bytes(close_payload[:2], "big")', UI_BROWSER)
        self.assertIn('"close_reason_redacted"', UI_BROWSER)
        self.assertNotIn('connection["close_reason"]', UI_BROWSER)
        self.assertNotIn('response_data.get("errorMessage")', UI_BROWSER)
        self.assertIn('handshake.get("host") == expected_host', OPENVSCODE_BROWSER)
        self.assertIn('"editor WebSocket closed or errored before the idle interval completed:', OPENVSCODE_BROWSER)
        self.assertIn('time.sleep(IDLE_SECONDS + 30)', OPENVSCODE_BROWSER)

    def test_openvscode_precleanup_logs_are_sanitized_and_close_is_distinguished_from_eof(self) -> None:
        with (
            patch.dict(
                os.environ,
                {"HOMEKHELPER_OPENVSCODE_E2E_PASSWORD": "diagnostic-test-password"},
            ),
            patch.object(sys, "path", [str(Path(__file__).parent), *sys.path]),
        ):
            spec = importlib.util.spec_from_file_location(
                "homekhelper_openvscode_diagnostic_test",
                Path(__file__).parent / "openvscode_browser_vm_e2e.py",
            )
            self.assertIsNotNone(spec)
            self.assertIsNotNone(spec.loader)
            openvscode_harness = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(openvscode_harness)

        raw_logs = (
            '2026-11-29T21:33:56Z error websocket EOF at /var/lib/homekhelper/private.txt '
            '?__hk_ticket=ticket-secret Authorization: Bearer bearer-secret '
            '{"access_token":"json-secret","api_key":"api-secret",'
            '"private_key":"private-secret","ssh_key":"ssh-secret"}\n'
            'error request ?client_key=query-secret rejected\n'
            'debug verbose browser assets loaded\n'
            'warn reconnect failed session=12345678-1234-5678-1234-567812345678'
        )
        safe_logs = openvscode_harness.redact_openvscode_container_logs(raw_logs)
        for secret in (
            "ticket-secret",
            "bearer-secret",
            "json-secret",
            "api-secret",
            "private-secret",
            "ssh-secret",
            "query-secret",
        ):
            self.assertNotIn(secret, safe_logs)
        self.assertNotIn("/var/lib/homekhelper/private.txt", safe_logs)
        self.assertNotIn("12345678-1234-5678-1234-567812345678", safe_logs)
        self.assertIn("[REDACTED]", safe_logs)
        self.assertIn("[PATH]", safe_logs)
        self.assertNotIn("debug verbose", safe_logs)

        runtime_calls: list[list[str]] = []

        def fake_guest_command(argv: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
            runtime_calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout=raw_logs, stderr="")

        with patch.object(openvscode_harness, "guest_command", side_effect=fake_guest_command):
            diagnostics = openvscode_harness.capture_openvscode_container_diagnostics(
                "12345678-1234-5678-1234-567812345678"
            )
        self.assertEqual(len(runtime_calls), 2)
        self.assertIn("pre-cleanup container diagnostics", diagnostics)
        self.assertIn("filtered_logs:", diagnostics)
        self.assertNotIn("bearer-secret", diagnostics)
        self.assertIn("tail -c 32768", runtime_calls[1][-1])

        self.assertEqual(
            browser_harness.websocket_termination_kind(
                {"closed": True, "close_code": 1000, "close_direction": "received_by_browser"}
            ),
            "close_frame_received",
        )
        self.assertEqual(
            browser_harness.websocket_termination_kind(
                {"closed": True, "close_code": None, "frame_error": False}
            ),
            "transport_closed_without_close_frame",
        )
        self.assertIn('"logs", "--timestamps", "--tail", "80"', OPENVSCODE_BROWSER)
        self.assertIn("capture_openvscode_container_diagnostics(session_id)", OPENVSCODE_BROWSER)
        finally_body = OPENVSCODE_BROWSER[OPENVSCODE_BROWSER.index("    finally:"):]
        self.assertLess(
            finally_body.index("capture_openvscode_container_diagnostics(session_id)"),
            finally_body.index("await fetch('/api/v1/openvscode/sessions/"),
        )

    def test_openvscode_iframe_worker_smoke_proves_exact_live_sessions(self) -> None:
        smoke = (Path(__file__).parent / "openvscode_cdp_iframe_smoke.py").read_text()
        self.assertIn('"/iframe-socket", "/worker-socket"', smoke)
        self.assertIn('value.get("target_type") == "iframe"', smoke)
        self.assertIn('value.get("target_type") == "worker"', smoke)
        self.assertIn('key.split(":", 1)[0] in devtools.enabled_network_targets', smoke)
        self.assertIn('value.get("closed") is True', smoke)
        self.assertIn('"websocket_handshakes": handshake_evidence', smoke)
        self.assertIn('"status": value.get("handshake_status")', smoke)
        self.assertIn('"frame_error": value.get("frame_error")', smoke)
        self.assertIn('def verify_redacted_close_metadata()', smoke)
        self.assertIn('raw_close_reason.decode() not in repr(connection)', smoke)
        self.assertIn('page_close_metadata_redacted', smoke)
        self.assertNotIn('connection["close_reason"]', UI_BROWSER)

    def test_openvscode_failure_diagnostics_include_api_and_dashboard_http_logs(self) -> None:
        self.assertIn("--unit=homekhelperd.service --lines=120", OPENVSCODE_FULL_GATE)
        self.assertIn("homekhelper-openvscode-e2e-access.json", OPENVSCODE_FULL_GATE)

    def test_openvscode_full_e2e_uses_guest_ready_done_and_filtered_access_logs(self) -> None:
        self.assertIn("openvscode-host-client.ready", OPENVSCODE_FULL_GATE)
        self.assertIn("openvscode-host-client.done", OPENVSCODE_FULL_GATE)
        self.assertIn("request>uri delete", OPENVSCODE_FULL_GATE)
        self.assertIn("request>headers delete", OPENVSCODE_FULL_GATE)
        self.assertIn("resp_headers delete", OPENVSCODE_FULL_GATE)
        self.assertNotIn("log_append", OPENVSCODE_FULL_GATE)
        self.assertIn('caddy validate --config "$caddyfile" --adapter caddyfile', OPENVSCODE_FULL_GATE)
        self.assertIn("--unit=caddy.service --lines=80", OPENVSCODE_FULL_GATE)

    def test_openvscode_browser_runs_from_host_via_guest_ssh_for_runtime_inspection(self) -> None:
        self.assertIn("HOMEKHELPER_OPENVSCODE_E2E_GUEST_SSH_PORT", OPENVSCODE_BROWSER)
        self.assertIn("def guest_command(", OPENVSCODE_BROWSER)
        self.assertIn("return guest_command([RUNTIME, *args], check=check)", OPENVSCODE_BROWSER)
        self.assertIn("dashboard_port = urlparse(DASHBOARD_ORIGIN).port or 443", OPENVSCODE_BROWSER)

    def test_openvscode_host_runner_uses_only_loopback_ssh_forward_and_host_chromium(self) -> None:
        self.assertIn("run_openvscode_host_client()", OPENVSCODE_VM_DRIVER)
        self.assertIn('"127.0.0.1:$host_https_port:127.0.0.1:8443"', OPENVSCODE_VM_DRIVER)
        self.assertIn("HOMEKHELPER_CHROMIUM=/usr/bin/chromium", OPENVSCODE_VM_DRIVER)
        self.assertIn("HOMEKHELPER_OPENVSCODE_E2E_GUEST_SSH_KEY", OPENVSCODE_VM_DRIVER)

    def test_container_vm_defaults_to_disk_backed_temp_and_rejects_tmpfs(self) -> None:
        self.assertIn('readonly default_vm_root="${TMPDIR:-/var/tmp}/', OPENVSCODE_VM_DRIVER)
        self.assertIn("stat -f -c %T -- \"$vm_storage_probe\"", OPENVSCODE_VM_DRIVER)
        self.assertIn("== tmpfs", OPENVSCODE_VM_DRIVER)
        self.assertIn("Refusing to place the disposable VM on tmpfs", OPENVSCODE_VM_DRIVER)
        self.assertIn("vm_storage_available_bytes < 17179869184", OPENVSCODE_VM_DRIVER)

    def test_openvscode_vm_guest_network_and_package_gates_default_closed(self) -> None:
        self.assertIn('HOMEKHELPER_VM_IMAGE_MODE:-offline', PROVISION_VM_GATE)
        self.assertIn('HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK:-0', PROVISION_VM_GATE)
        self.assertIn('HOMEKHELPER_VM_OFFLINE:-1', CONTAINER_UI_GATE)
        self.assertIn('HOMEKHELPER_VM_OFFLINE:-1', EXTERNAL_FIREWALL_GATE)
        self.assertIn('HOMEKHELPER_VM_OFFLINE:-1', OPENVSCODE_FULL_GATE)
        self.assertIn('HOMEKHELPER_VM_IMAGE_MODE:-offline', OPENVSCODE_VM_DRIVER)
        self.assertIn('HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=1', CONTAINER_UI_GATE)
        self.assertIn('HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=1', EXTERNAL_FIREWALL_GATE)
        self.assertIn('HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=1', OPENVSCODE_FULL_GATE)
        self.assertIn('HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=1', OPENVSCODE_VM_DRIVER)
        self.assertIn('apt-get update --quiet', CONTAINER_UI_GATE)
        self.assertIn('if test "$offline_mode" = 1; then', CONTAINER_UI_GATE)
        self.assertIn('Offline OpenVSCode E2E requires the pinned image preloaded', OPENVSCODE_FULL_GATE)
        self.assertIn('Offline OpenVSCode runtime E2E requires the nginx base image preloaded', OPENVSCODE_RUNTIME_GATE)

    def test_online_external_firewall_guest_receives_offline_policy_explicitly(self) -> None:
        remote = EXTERNAL_FIREWALL_GATE[
            EXTERNAL_FIREWALL_GATE.index('<<\'REMOTE\''):
        ]
        self.assertIn('bash -s -- \'$guest_binary\' \'$offline_mode\'', EXTERNAL_FIREWALL_GATE)
        self.assertIn('readonly offline_mode="$2"', remote)

    def test_openvscode_vm_runner_verifies_live_qemu_network_before_guest_mutations(self) -> None:
        verifier = OPENVSCODE_VM_DRIVER[OPENVSCODE_VM_DRIVER.index('verify_qemu_network_argv()'):]
        self.assertIn('qemu_executable=$(readlink -- "/proc/$guest_pid/exe")', verifier)
        self.assertIn('${qemu_executable##*/} == qemu-system-x86_64', verifier)
        self.assertNotIn('"/proc/$guest_pid/comm"', verifier)
        self.assertIn('mapfile -d \'\' -t qemu_argv < "/proc/$guest_pid/cmdline"', verifier)
        self.assertIn('[[ $nic_value == "$expected_nic" ]]', verifier)
        self.assertIn('readonly expected_restrict=\'restrict=on\'', OPENVSCODE_VM_DRIVER)
        self.assertIn('expected_nic="user,${expected_restrict:+$expected_restrict,}model=virtio-net-pci,hostfwd=tcp:127.0.0.1:', verifier)
        self.assertIn('Refusing to continue: additional QEMU network backend', verifier)
        self.assertIn('verify_qemu_network_argv \'package installation\'', OPENVSCODE_VM_DRIVER)
        self.assertIn('verify_qemu_network_argv \'HomeKhelper installation\'', OPENVSCODE_VM_DRIVER)
        self.assertIn('HOMEKHELPER_VM_LAN_LINKS', OPENVSCODE_VM_DRIVER)
        self.assertIn('SSH port explicitly bound to `127.0.0.1`', (Path(__file__).parents[1] / 'docs/plugins/openvscode.md').read_text())

    def test_openvscode_vm_cleanup_handles_preprovision_failure_without_vm_root(self) -> None:
        cleanup = OPENVSCODE_VM_DRIVER.split("cleanup() {", 1)[1].split(
            "\ntrap cleanup EXIT", 1
        )[0]
        self.assertIn("base_check_log=/dev/null", cleanup)
        self.assertIn("if [[ -d $vm_root && ! -L $vm_root ]]", cleanup)
        self.assertIn('> "$base_check_log" 2>&1', cleanup)
        self.assertNotIn('> "$vm_root/qemu-img-check-base.log"', cleanup)

    def test_openvscode_guest_cleanup_builds_valid_privileged_remove_json(self) -> None:
        self.assertIn(
            'json.dumps({"open_vs_code":{"runtime":sys.argv[1],"command":{"action":"remove","id":sys.argv[2]}}}))',
            OPENVSCODE_FULL_GATE,
        )

    def test_openvscode_failure_probes_runtime_with_bounded_redacted_diagnostics(self) -> None:
        self.assertIn("readonly diagnostic_log='/var/log/homekhelper-openvscode-e2e.log'", OPENVSCODE_FULL_GATE)
        self.assertIn('umask 077', OPENVSCODE_FULL_GATE)
        self.assertIn('chmod 0600 "$diagnostic_log"', OPENVSCODE_FULL_GATE)
        self.assertIn('exec > >(tee -a "$diagnostic_log") 2>&1', OPENVSCODE_FULL_GATE)
        self.assertIn("docker.service --lines=80 --output=cat", OPENVSCODE_FULL_GATE)
        self.assertIn("s/hk-openvscode-[A-Za-z0-9-]+/[CONTAINER]/g", OPENVSCODE_FULL_GATE)
        self.assertIn(
            "(token|ticket|secret|password|csrf|authorization|credential|key)",
            OPENVSCODE_FULL_GATE,
        )
        self.assertIn("[REDACTED]", OPENVSCODE_FULL_GATE)
        self.assertIn('timeout --signal=TERM --kill-after=1s 5s "$runtime" info', OPENVSCODE_FULL_GATE)
        self.assertIn('timeout --signal=TERM --kill-after=1s 5s "$runtime" ps', OPENVSCODE_FULL_GATE)
        self.assertIn('timeout --signal=TERM --kill-after=1s 5s "$runtime" inspect', OPENVSCODE_FULL_GATE)
        self.assertIn('systemctl show --property=MainPID --value homekhelper-privileged.service', OPENVSCODE_FULL_GATE)
        self.assertIn('re.fullmatch(r"hk-openvscode-([0-9a-fA-F-]{36})", name)', OPENVSCODE_FULL_GATE)
        self.assertIn("OpenVSCode diagnostic docker_info outcome=%s elapsed_ms=%s", OPENVSCODE_FULL_GATE)
        self.assertIn("OpenVSCode diagnostic docker_inspect outcome=%s elapsed_ms=%s", OPENVSCODE_FULL_GATE)
        self.assertNotIn("docker inspect \"$diagnostic_name\"", OPENVSCODE_FULL_GATE)

    def test_openvscode_provider_logs_helper_and_readiness_completion_without_endpoints(self) -> None:
        provider = OPENVSCODE_DAEMON_SOURCE[
            OPENVSCODE_DAEMON_SOURCE.index("impl OpenVsCodeContainerProvider for UnixSocketOpenVsCodeProvider") :
            OPENVSCODE_DAEMON_SOURCE.index("#[async_trait]", OPENVSCODE_DAEMON_SOURCE.index(
                "impl OpenVsCodeContainerProvider for UnixSocketOpenVsCodeProvider"
            ))
        ]
        self.assertIn("OpenVSCode provider helper response finished", provider)
        self.assertIn("OpenVSCode private upstream readiness finished", provider)
        self.assertIn("elapsed_ms", provider)
        log_positions = []
        for marker in ("tracing::info!(", "tracing::warn!("):
            offset = 0
            while (index := provider.find(marker, offset)) >= 0:
                log_positions.append(index)
                offset = index + len(marker)
        log_positions.sort()
        log_calls = [provider[index : provider.index(");", index) + 2] for index in log_positions]
        self.assertEqual(len(log_calls), 3)
        for log_call in log_calls:
            self.assertNotIn("endpoint.address", log_call)
            self.assertNotIn("launch.workspace", log_call)

    def test_installer_e2e_proves_daemon_source_artifact_and_running_hashes(self) -> None:
        self.assertIn("daemon_source_sha256=$(sha256sum", INSTALL_VM_GATE)
        self.assertIn("daemon_artifact_sha256=$(sha256sum", INSTALL_VM_GATE)
        self.assertIn('sha256sum "/proc/$daemon_pid/exe"', INSTALL_VM_GATE)
        self.assertIn("[[ $running_daemon_sha256 == \"$expected_daemon_sha256\" ]]", INSTALL_VM_GATE)
        reuse_branch = INSTALL_VM_GATE[INSTALL_VM_GATE.index("if [[ $reuse_build_artifacts == 1 ]]; then") :]
        self.assertIn("cargo build --workspace --locked --jobs 1", reuse_branch)

    def test_installer_vm_selects_production_btrfs_or_ext4_development_path(self) -> None:
        self.assertIn(
            "state_filesystem=$(findmnt --noheadings --output FSTYPE --target /var/lib)",
            INSTALL_VM_GATE,
        )
        self.assertIn("if [[ $state_filesystem == btrfs ]]; then", INSTALL_VM_GATE)
        self.assertIn(
            '"$root/packaging/install-debian.sh" --artifacts "$artifacts" --enable',
            INSTALL_VM_GATE,
        )
        self.assertIn("btrfs subvolume show /var/lib/homekhelper", INSTALL_VM_GATE)
        self.assertIn("HomeKhelper managed state requires Btrfs", INSTALL_VM_GATE)
        self.assertIn("filesystem_install_args=(--allow-unsupported-filesystem)", INSTALL_VM_GATE)
        self.assertIn('"${filesystem_install_args[@]}" --enable', INSTALL_VM_GATE)
        self.assertIn('expected_snapshot_filesystem=btrfs', INSTALL_VM_GATE)
        self.assertIn('expected_snapshot_filesystem=unsupported', INSTALL_VM_GATE)
        self.assertIn('"\\"snapshot_fs\\":\\"$expected_snapshot_filesystem\\""', INSTALL_VM_GATE)

    def test_installer_vm_staging_uses_bounded_disk_space_and_owned_cleanup(self) -> None:
        self.assertIn("remote_stage_max_bytes=4294967296", INSTALL_VM_GATE)
        self.assertIn("remote_stage_reserve_bytes=268435456", INSTALL_VM_GATE)
        self.assertIn("mktemp -d /var/tmp/homekhelper-installer-e2e.XXXXXXXX", INSTALL_VM_GATE)
        self.assertIn("du --summarize --bytes", INSTALL_VM_GATE)
        self.assertIn("stage_bytes <= remote_stage_max_bytes", INSTALL_VM_GATE)
        self.assertIn("findmnt --noheadings --output FSTYPE --target /var/tmp", INSTALL_VM_GATE)
        self.assertIn("df -B1 --output=avail", INSTALL_VM_GATE)
        self.assertNotIn("df -P -B1 --output=avail", INSTALL_VM_GATE)
        self.assertIn("insufficient free space under VM /var/tmp before artifact copy", INSTALL_VM_GATE)
        cleanup = INSTALL_VM_GATE[
            INSTALL_VM_GATE.index("cleanup() {") : INSTALL_VM_GATE.index("trap cleanup EXIT")
        ]
        owner_check = cleanup.index("stat -c '%u:%a' -- \"$stage\")")
        removal = cleanup.index('rm -rf -- "$stage"')
        self.assertLess(owner_check, removal)
        self.assertIn("[ ! -L \"$stage\" ]", cleanup)

    def test_openvscode_handler_logs_only_outcome_and_elapsed_time(self) -> None:
        handler = API_SOURCE[
            API_SOURCE.index("async fn start_openvscode(") : API_SOURCE.index(
                "/// Report editor availability", API_SOURCE.index("async fn start_openvscode(")
            )
        ]
        self.assertIn("OpenVSCode start handler entered", handler)
        self.assertIn('outcome = "authorization_error"', handler)
        self.assertIn('outcome = "authorized"', handler)
        self.assertIn("OpenVSCode start controller call began", handler)
        self.assertIn("elapsed_ms", handler)
        self.assertIn('outcome = "success"', handler)
        self.assertIn('outcome = "controller_error"', handler)
        self.assertNotIn("selected_file =", handler)
        self.assertNotIn("error = %error", handler)

    def test_openvscode_helper_logs_only_static_stage_timing(self) -> None:
        start = PRIVILEGED_SOURCE.index("fn run_openvscode_stage(")
        end = PRIVILEGED_SOURCE.index("fn run_openvscode_output(", start)
        stage_logger = PRIVILEGED_SOURCE[start:end]
        self.assertIn("stage: &'static str", stage_logger)
        self.assertIn("elapsed_ms={}", stage_logger)
        self.assertIn('if result.is_ok() { "success" } else { "error" }', stage_logger)
        self.assertNotIn("argv", stage_logger[stage_logger.index("eprintln!("):])
        self.assertNotIn("binary", stage_logger[stage_logger.index("eprintln!("):])

    def test_openvscode_privileged_socket_logs_and_closes_the_typed_response(self) -> None:
        start = PRIVILEGED_SOURCE.index("fn serve_connection(")
        end = PRIVILEGED_SOURCE.index("fn serve(", start)
        connection = PRIVILEGED_SOURCE[start:end]
        self.assertIn("OpenVSCode helper response prepared outcome={}", connection)
        self.assertIn("OpenVSCode helper response write outcome={}", connection)
        self.assertIn("OpenVSCode helper response EOF outcome={}", connection)
        self.assertIn("stream.shutdown(std::net::Shutdown::Write)", connection)
        self.assertNotIn("endpoint.address", connection)
        self.assertNotIn("launch.workspace", connection)

    def test_oidc_browser_fixtures_use_profile_scoped_devtools_startup(self) -> None:
        for provider, source in (
            ("Keycloak", KEYCLOAK_UI_GATE),
            ("Kanidm", KANIDM_UI_GATE),
        ):
            with self.subTest(provider=provider):
                self.assertIn("start_chromium(", source)
                self.assertIn("connect_browser(", source)
                self.assertIn("stderr_path,", source)
                self.assertIn("environment={**os.environ, \"HOME\": str(profile)}", source)
                self.assertNotIn("page_websocket_url(debug_port)", source)

    def test_browser_target_selection_waits_for_expected_web_origin(self) -> None:
        blank = {
            "type": "page",
            "url": "about:blank",
            "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/blank",
        }
        browser_start = {
            "type": "page",
            "url": "chrome://newtab/",
            "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/newtab",
        }
        other_origin = {
            "type": "page",
            "url": "http://127.0.0.1:9081/",
            "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/other",
        }
        expected_page = {
            "type": "page",
            "url": "http://127.0.0.1:9080/dashboard/",
            "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/homekhelper",
        }
        pages = [blank, browser_start, other_origin, expected_page]

        self.assertIsNone(select_page_target(pages[:3], "http://127.0.0.1:9080/base/path"))
        self.assertEqual(select_any_page_target(pages[:1]), blank)
        self.assertEqual(
            select_page_target(pages, "http://127.0.0.1:9080/base/path"),
            expected_page,
        )

    def test_blank_page_target_is_reused_for_explicit_navigation(self) -> None:
        blank = {
            "type": "page",
            "url": "about:blank",
            "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/blank",
        }
        response = io.BytesIO(json.dumps([blank]).encode())
        with patch.object(browser_harness.urllib.request, "urlopen", return_value=response):
            websocket_url = page_websocket_url(
                9222,
                "http://127.0.0.1:9080/base/path",
                timeout=0,
            )

        self.assertEqual(websocket_url, blank["webSocketDebuggerUrl"])

    def test_empty_target_list_uses_browser_protocol_to_create_and_verify_page(self) -> None:
        expected_page = {
            "type": "page",
            "id": "new-homekhelper-page",
            "url": "http://127.0.0.1:9080/dashboard/",
            "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/homekhelper",
        }
        responses = [
            io.BytesIO(b"[]"),
            io.BytesIO(json.dumps([expected_page]).encode()),
        ]
        calls = []

        class BrowserDevToolsFixture:
            def __init__(self, websocket_url: str, connect_timeout: float = 10) -> None:
                self.websocket_url = websocket_url
                self.connect_timeout = connect_timeout
                self.socket = self.SocketFixture()

            class SocketFixture:
                def settimeout(self, timeout: float) -> None:
                    self.timeout = timeout

            def command(self, method: str, **params: object) -> dict:
                calls.append((method, params))
                return {"targetId": "new-homekhelper-page"}

            def close(self) -> None:
                return None

        with (
            patch.object(
                browser_harness,
                "browser_websocket_url",
                return_value="ws://127.0.0.1:9222/devtools/browser/test",
            ),
            patch.object(browser_harness, "DevTools", BrowserDevToolsFixture),
            patch.object(browser_harness.urllib.request, "urlopen", side_effect=responses),
        ):
            websocket_url = page_websocket_url(
                9222,
                "http://127.0.0.1:9080/base/path",
                timeout=0,
                stderr_path=Path("/tmp/chromium-stderr-fixture"),
            )

        self.assertEqual(websocket_url, expected_page["webSocketDebuggerUrl"])
        self.assertEqual(
            calls,
            [("Target.createTarget", {"url": "http://127.0.0.1:9080/base/path"})],
        )

    def test_browser_websocket_parser_checks_loopback_port_and_complete_line(self) -> None:
        expected = "ws://127.0.0.1:9222/devtools/browser/ABC123"
        self.assertEqual(
            extract_browser_websocket_url(f"DevTools listening on {expected}\n", 9222),
            expected,
        )
        self.assertIsNone(
            extract_browser_websocket_url("DevTools listening on ws://127.0.0.1:9222/devtools/browser/ABC123", 9222)
        )
        self.assertIsNone(
            extract_browser_websocket_url(
                "DevTools listening on ws://127.0.0.1:9223/devtools/browser/ABC123\n", 9222
            )
        )
        self.assertIsNone(
            extract_browser_websocket_url(
                "DevTools listening on ws://0.0.0.0:9222/devtools/browser/ABC123\n", 9222
            )
        )

    def test_browser_websocket_log_wait_ignores_incomplete_line_and_times_out(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            stderr_path = Path(temporary_directory) / "chromium-stderr.log"
            stderr_path.write_text(
                "DevTools listening on ws://127.0.0.1:9222/devtools/browser/partial",
                encoding="utf-8",
            )
            with (
                patch.object(browser_harness.time, "monotonic", side_effect=[0.0, 0.0, 1.0]),
                patch.object(browser_harness.time, "sleep"),
            ):
                with self.assertRaisesRegex(RuntimeError, "complete DevTools WebSocket line"):
                    browser_websocket_url(9222, stderr_path, timeout=0.5)

    def test_chromium_failure_details_preserve_process_and_stderr(self) -> None:
        class ProcessFixture:
            pid = 42
            args = ["chromium", "--remote-debugging-port=9222"]

            @staticmethod
            def poll() -> int:
                return 17

        with tempfile.TemporaryDirectory() as temporary_directory:
            stderr_path = Path(temporary_directory) / "chromium-stderr.log"
            stderr_path.write_bytes(b"chromium fixture failure")
            details = chromium_failure_details(ProcessFixture(), stderr_path)

        self.assertIn("pid=42", details)
        self.assertIn("exit_code=17", details)
        self.assertIn("--remote-debugging-port=9222", details)
        self.assertIn("chromium fixture failure", details)

    def test_acceptance_temp_parent_is_configurable_for_short_owned_paths(self) -> None:
        self.assertIn(
            'HOMEKHELPER_ACCEPTANCE_TMPDIR_PARENT:-/tmp',
            SOURCE,
        )
        self.assertIn('readonly temporary_directory="${temporary_parent%/}/hkacc-${UID}-$$"', SOURCE)
        self.assertIn('temporary_directory == "$temporary_parent"/hkacc-', SOURCE)

    def test_acceptance_can_reuse_a_preflighted_signed_candidate(self) -> None:
        self.assertIn('HOMEKHELPER_SKIP_RELEASE_PREFLIGHT:-0', SOURCE)
        self.assertIn('skipping the preflight requires an existing signed candidate directory', SOURCE)
        self.assertIn('run tools/candidate_artifact.sh verify "$candidate_directory"', SOURCE)
        self.assertIn('readonly record_directory=$(mktemp -d', SOURCE)
        self.assertIn('HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory"', SOURCE)

    def test_every_gate_requires_candidate_verification_after_candidate_setup(self) -> None:
        runner = shell_function("run", "\n# The installer deliberately")
        formatter = shell_function("format_command_label", "\nrun()")
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "tools").mkdir()
            verifier_log = root / "verifier.log"
            verifier = root / "tools/candidate_artifact.sh"
            verifier.write_text(
                f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> {shlex.quote(str(verifier_log))}\nexit 1\n"
            )
            verifier.chmod(0o755)
            script = (
                "set -euo pipefail\n"
                f"record_directory={shlex.quote(str(root))}\n"
                f"candidate_directory={shlex.quote(str(root / 'candidate'))}\n"
                'results_file="$record_directory/results.tsv"\n'
                'candidate_artifact_ready=1\n'
                "step_number=0\n"
                f"{formatter}\n{runner}\n"
                "run bash -c 'echo fixture-gate-passed'\n"
                'touch "$record_directory/continued"\n'
            )
            result = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True, cwd=root
            )

            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(verifier_log.read_text().strip(), f"verify {root / 'candidate'}")
            self.assertIn("failed", (root / "results.tsv").read_text())
            self.assertFalse((root / "continued").exists())

    def test_acceptance_command_records_redact_secret_environment_and_flag_values(self) -> None:
        formatter = shell_function("format_command_label", "\nrun()")
        runner = shell_function("run", "\nrecord_candidate_evidence")
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            script = (
                "set -euo pipefail\n"
                f"record_directory={shlex.quote(str(root))}\n"
                f"candidate_directory={shlex.quote(str(root / 'candidate'))}\n"
                'results_file="$record_directory/results.tsv"\n'
                "candidate_artifact_ready=0\n"
                "step_number=0\n"
                f"{formatter}\n{runner}\n"
                "formatted=$(format_command_label env HOMEKHELPER_VM_ADMIN_PASSWORD=vm-secret "
                "HOMEKHELPER_SIGNING_KEY=signing-secret --password cli-secret "
                "--token api-secret bash -c true)\n"
                "printf '%s\\n' \"$formatted\"\n"
                "run env HOMEKHELPER_VM_ADMIN_PASSWORD=vm-secret "
                "HOMEKHELPER_API_TOKEN=api-secret HOMEKHELPER_SIGNING_KEY=signing-secret "
                "bash -c 'test -n \"$HOMEKHELPER_VM_ADMIN_PASSWORD\"'\n"
            )
            result = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True, cwd=root
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            results = (root / "results.tsv").read_text()
            for output in (result.stdout, results):
                self.assertNotIn("vm-secret", output)
                self.assertNotIn("api-secret", output)
                self.assertNotIn("signing-secret", output)
                self.assertIn("HOMEKHELPER_VM_ADMIN_PASSWORD=REDACTED", output)
                self.assertIn("HOMEKHELPER_SIGNING_KEY=REDACTED", output)
            self.assertIn("--password REDACTED", result.stdout)
            self.assertIn("--token REDACTED", result.stdout)

    def test_candidate_evidence_binds_commit_archive_and_signature_digests(self) -> None:
        recorder = shell_function(
            "record_candidate_evidence", "\n# The non-mutating candidate checks"
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            candidate = root / "candidate"
            record = root / "record"
            candidate.mkdir()
            record.mkdir()
            source_commit = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], text=True, cwd=Path(__file__).parents[1]
            ).strip()
            manifest = candidate / "candidate-artifact.manifest"
            archive = candidate / "candidate-artifact.tar"
            signature = candidate / "candidate-artifact.sig"
            manifest.write_text(f"commit {source_commit}\n")
            archive.write_bytes(b"signed candidate archive")
            signature.write_bytes(b"candidate signature")
            script = (
                "set -euo pipefail\n"
                f"candidate_directory={shlex.quote(str(candidate))}\n"
                f"record_directory={shlex.quote(str(record))}\n"
                "candidate_artifact_ready=0\n"
                f"{recorder}\n"
                "record_candidate_evidence\n"
                "printf '%s\\n' \"$candidate_artifact_ready\"\n"
            )
            result = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True,
                cwd=Path(__file__).parents[1],
            )

            evidence = (record / "candidate-evidence.txt").read_text()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "1")
            self.assertIn(f"candidate-commit {source_commit}", evidence)
            self.assertIn(
                "candidate-archive-sha256 "
                + hashlib.sha256(archive.read_bytes()).hexdigest(),
                evidence,
            )
            self.assertIn(
                "candidate-signature-sha256 "
                + hashlib.sha256(signature.read_bytes()).hexdigest(),
                evidence,
            )

    def test_candidate_smoke_gate_checks_signed_install_recovery_and_diagnostics_payloads(self) -> None:
        for relative_path in (
            "packaging/install-debian.sh",
            "packaging/install-verified-debian.sh",
            "packaging/recover-debian-install.sh",
            "packaging/systemd/homekhelperd.service",
            "packaging/systemd/homekhelper-privileged.service",
            "packaging/systemd/homekhelper-luks-boot@.service",
        ):
            with self.subTest(relative_path=relative_path):
                self.assertIn(relative_path, CANDIDATE_ARTIFACT_TEST)
        self.assertIn("signed candidate diagnostics differ from the release source", CANDIDATE_ARTIFACT_TEST)
        self.assertIn("candidate_artifact_test.sh", (Path(__file__).parents[1] / "Makefile").read_text())

    def test_candidate_evidence_rejects_a_different_source_commit(self) -> None:
        recorder = shell_function(
            "record_candidate_evidence", "\n# The non-mutating candidate checks"
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            candidate = root / "candidate"
            record = root / "record"
            candidate.mkdir()
            record.mkdir()
            (candidate / "candidate-artifact.manifest").write_text(
                "commit " + ("0" * 40) + "\n"
            )
            (candidate / "candidate-artifact.tar").write_bytes(b"archive")
            (candidate / "candidate-artifact.sig").write_bytes(b"signature")
            script = (
                "set -euo pipefail\n"
                f"candidate_directory={shlex.quote(str(candidate))}\n"
                f"record_directory={shlex.quote(str(record))}\n"
                "candidate_artifact_ready=0\n"
                f"{recorder}\n"
                "record_candidate_evidence\n"
            )
            result = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True,
                cwd=Path(__file__).parents[1],
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not match source checkout", result.stderr)
            self.assertFalse((record / "candidate-evidence.txt").exists())

    def test_vm_ssh_port_uses_the_provisioner_default_when_not_explicit(self) -> None:
        self.assertIn(
            'readonly vm_ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"',
            SOURCE,
        )
        self.assertIn('export HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port"', SOURCE)

    def test_signed_candidate_is_the_release_installer_input(self) -> None:
        self.assertIn(
            'HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory"',
            SOURCE,
        )
        self.assertIn(
            'HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory" \\',
            SOURCE,
        )
        self.assertIn("make verified-install-vm-e2e", SOURCE)
        self.assertIn('"$candidate_packaging/install-debian.sh"', VERIFIED_INSTALL_VM)
        self.assertIn('candidate="$artifact_directory/$binary"', VERIFIED_INSTALL_VM)
        self.assertIn('"$release_attester" sign', VERIFIED_INSTALL_VM)
        self.assertIn('diagnostics-pending.log', VERIFIED_INSTALL_VM)
        self.assertIn('"$candidate_directory"', VERIFIED_INSTALL_VM)

    def test_signed_installer_candidate_detects_optional_worker_from_archive_members(self) -> None:
        self.assertIn('candidate_commit == "$source_commit"', INSTALL_VM_GATE)
        self.assertIn(
            "does not match installer test source",
            INSTALL_VM_GATE,
        )
        self.assertIn("worker_member='target/debug/homekhelper-wasm-component-worker'", INSTALL_VM_GATE)
        self.assertIn(
            'grep --fixed-strings --line-regexp "$worker_member" > /dev/null',
            INSTALL_VM_GATE,
        )
        self.assertNotIn(
            'grep --fixed-strings --line-regexp --quiet "$worker_member"',
            INSTALL_VM_GATE,
        )
        self.assertIn('worker_candidate_present=true', INSTALL_VM_GATE)
        self.assertIn('if [[ $worker_candidate_present == true ]]; then', INSTALL_VM_GATE)
        self.assertNotIn(
            'if [[ -x $candidate_unpack_directory/target/debug/homekhelper-wasm-component-worker ]]',
            INSTALL_VM_GATE,
        )
        self.assertIn("local staged worker package is incomplete", INSTALL_VM_GATE)
        self.assertIn("guest received an incomplete component-worker package after SCP", INSTALL_VM_GATE)

    def test_compose_caddy_browser_gate_preserves_the_signed_candidate(self) -> None:
        self.assertNotIn("env -u HOMEKHELPER_SIGNED_CANDIDATE_DIR", OPENVSCODE_VM_DRIVER)
        self.assertIn(
            "tools/container_caddy_route_vm_e2e.sh",
            SOURCE,
        )
        self.assertIn(
            'HOMEKHELPER_CONTAINER_CADDY_VM_ROOT="$caddy_vm_root"',
            SOURCE,
        )
        self.assertIn('candidate_artifact.sh verify "$candidate_directory_absolute"', OPENVSCODE_VM_DRIVER)
        self.assertIn('tools/install_vm_e2e.sh', OPENVSCODE_VM_DRIVER)
        self.assertIn('daemon_source_sha256 == "$daemon_artifact_sha256"', INSTALL_VM_GATE)
        self.assertIn('running_daemon_sha256 == "$expected_daemon_sha256"', INSTALL_VM_GATE)
        self.assertIn('def compose_browser_expression(', UI_BROWSER)
        self.assertIn("'embedded application to open'", UI_BROWSER)
        self.assertIn("stage=\"import\"", UI_BROWSER)
        self.assertIn("stage=\"deploy\"", UI_BROWSER)
        self.assertIn("stage=\"update\"", UI_BROWSER)
        self.assertIn("stage=\"remove\"", UI_BROWSER)
        self.assertIn("test.stage === 'deploy' || test.stage === 'remove'", UI_BROWSER)
        self.assertIn(
            "      }}\n      if (test.stage === 'deploy' || test.stage === 'remove') {{",
            UI_BROWSER,
        )
        self.assertIn("confirmation.dispatchEvent(new Event('input'", UI_BROWSER)
        self.assertIn("launcher.dispatchEvent(new Event('input'", UI_BROWSER)
        self.assertIn("form is invalid before Apply", UI_BROWSER)
        self.assertIn("test.stage === 'remove' && routes.some", UI_BROWSER)
        self.assertIn("verify_compose_caddy_route(compose_hostname, 28483)", UI_BROWSER)
        self.assertIn("verify_compose_caddy_route(compose_hostname, 28484)", UI_BROWSER)
        self.assertIn("Apps manager Import Compose action", UI_BROWSER)
        self.assertIn("page state: ${{JSON.stringify(pageState)}}", UI_BROWSER)
        self.assertIn("Compose ${{test.stage}} fetch failed for ${{url}}", UI_BROWSER)
        self.assertIn("const readPost = async", UI_BROWSER)
        self.assertIn("primary test error", UI_BROWSER)
        self.assertIn("devtools.capture_navigation_network = True", UI_BROWSER)
        self.assertIn('devtools.command("Network.enable")', UI_BROWSER)
        self.assertIn("compose_browser_network_events(devtools)", UI_BROWSER)
        self.assertIn("Docker catalog Deploy action did not render; page state:", UI_BROWSER)
        self.assertIn("targetCardPresent: cards.some", UI_BROWSER)
        self.assertNotIn("await delay(350);\n                        const deploy =", UI_BROWSER)
        self.assertIn("operation trace: ${{JSON.stringify(operationTrace)}}", UI_BROWSER)
        self.assertIn("routes.filter(route => String(route?.app_id || '').startsWith(test.prefix))", UI_BROWSER)
        self.assertIn("operationTrace[operationTrace.length - 1].routes", UI_BROWSER)
        self.assertIn("traceEntry.requestBody = JSON.parse(options?.body || '{{}}')", UI_BROWSER)
        self.assertIn("Compose ${{test.stage}} apply handler completion", UI_BROWSER)
        self.assertIn("toastText.startsWith('Compose reconciled:') && !form.isConnected", UI_BROWSER)
        self.assertIn("}}, `Compose ${{test.stage}} apply handler completion`, 600);", UI_BROWSER)
        self.assertIn("Application administration settings", UI_BROWSER)
        self.assertIn("Network and node provider settings", UI_BROWSER)
        self.assertIn("!panel?.hidden && row && actions && buttons.length >= 4", UI_BROWSER)
        self.assertIn("button.getBoundingClientRect().height >= 44", UI_BROWSER)
        self.assertIn("Create stack action did not return after image update; page state:", UI_BROWSER)
        self.assertNotIn("await delay(250);\n                        }}\n                        const createStackAfterUpdate", UI_BROWSER)
        home_return = UI_BROWSER.index("const homeNavigation = [...document.querySelectorAll('#nav button')]")
        apps_after_home = UI_BROWSER.index("const appsNavigationAfterHome = [...document.querySelectorAll('#nav button')]", home_return)
        self.assertLess(home_return, apps_after_home)
        self.assertIn("Apps manager did not render after returning Home", UI_BROWSER[apps_after_home:])
        compose_expression = UI_BROWSER[
            UI_BROWSER.index("def compose_browser_expression(") :
            UI_BROWSER.index("def cleanup_compose_browser_expression(")
        ]
        preview = compose_expression.index("previewButton.click()")
        self.assertLess(preview, compose_expression.index("if (test.publishProxy)"))
        self.assertLess(preview, compose_expression.index("removal.checked = true"))
        self.assertLess(preview, compose_expression.index("launcher.value = test.stage"))
        self.assertLess(preview, compose_expression.index("applyButton.click()"))

    def test_tailnet_storage_and_s3_vm_gates_consume_the_signed_candidate(self) -> None:
        for source, executable in (
            (TAILNET_GATE, "target/debug/homekhelperd"),
            (STORAGE_FORMAT_GATE, "target/debug/homekhelper-privileged"),
            (BACKUP_S3_GATE, "target/debug/homekhelperd"),
        ):
            with self.subTest(executable=executable):
                self.assertIn('candidate_artifact.sh" verify "$candidate_directory"', source)
                self.assertIn(f'-- {executable}', source)

    def test_traefik_runtime_gate_uses_signed_candidate_and_live_guest_provider(self) -> None:
        self.assertIn('candidate_artifact.sh" verify "$candidate_directory"', TRAEFIK_GATE)
        self.assertIn('target/debug/homekhelperd', TRAEFIK_GATE)
        self.assertIn('target/debug/homekhelper-privileged', TRAEFIK_GATE)
        self.assertIn('installed-artifacts.sha256', TRAEFIK_GATE)
        self.assertIn("systemd-detect-virt --vm", TRAEFIK_GATE)
        self.assertIn('api_post \'vpn.reverse-proxy.traefik/operations/apply\'', TRAEFIK_GATE)
        self.assertIn('probe_route "$original_host"', TRAEFIK_GATE)
        self.assertIn('probe_route "$edited_host"', TRAEFIK_GATE)
        self.assertIn('before_rollback=$(sha256sum', TRAEFIK_GATE)
        self.assertIn('after_rollback=$(sha256sum', TRAEFIK_GATE)
        self.assertIn('HOMEKHELPER_RUN_TRAEFIK_VM_E2E=1', SOURCE)
        self.assertIn('make traefik-vm-e2e', SOURCE)
        self.assertIn('tools/traefik_vm_e2e.sh', (Path(__file__).parents[1] / "Makefile").read_text())

    def test_traefik_helper_validates_static_config_before_dynamic_apply(self) -> None:
        apply_body = PRIVILEGED_LIBRARY.split("pub fn apply_traefik(", 1)[1].split(
            "/// Apply only the generated dnsmasq include", 1
        )[0]
        self.assertIn('actions.validate_traefik(&paths.traefik_main)?;', apply_body)
        self.assertNotIn('actions.validate_traefik(&temporary)', apply_body)
        self.assertIn('"check-config"', PRIVILEGED_SOURCE)

    def test_optional_builder_bootstrap_gate_is_candidate_bound_and_guest_scoped(self) -> None:
        for expected in (
            "HOMEKHELPER_RUN_BUILDER_SETUP_VM_E2E",
            "HOMEKHELPER_SIGNED_CANDIDATE_DIR",
            "target/debug/corec",
            "installed-artifacts.sha256",
            "packaging/homekhelper-builder-setup.sh",
            'git -C "$project_root" archive --format=tar "$candidate_commit" web',
            'sha256sum --check --status',
            '(cd -- "$root" && /usr/bin/corec build',
            "[[ -f $root/web/index.html",
            "builder setup rollback",
            "injected builder activation failure",
            "systemd-created StateDirectory behind",
            "127.0.0.1:9444",
            "/healthz",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, BUILDER_SETUP_VM_GATE)
        self.assertIn("make builder-setup-vm-e2e", SOURCE)
        self.assertIn("HOMEKHELPER_RUN_BUILDER_SETUP_VM_E2E=1", SOURCE)
        self.assertIn("builder-setup-vm-e2e:", (Path(__file__).parents[1] / "Makefile").read_text())

    def test_real_builder_service_plugin_install_gate_is_loopback_https_and_signed(self) -> None:
        for expected in (
            '"builder-serve"',
            '"registry-publish"',
            '"/api/v1/generations/plugins/install"',
            '"https://127.0.0.1:',
            '"--registry-ca-certificate"',
            '"verify"',
            "cached response on replay",
            '"127.0.0.1"',
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, BUILDER_SERVICE_INSTALL_GATE)
        makefile = (Path(__file__).parents[1] / "Makefile").read_text()
        self.assertIn("plugin-builder-service-e2e:", makefile)
        self.assertIn("taskset -c 2 env CARGO_BUILD_JOBS=1 cargo build", makefile)

    def test_signed_plugin_buildd_activation_is_part_of_linux_v0_acceptance(self) -> None:
        gate = "make plugin-buildd-activation-vm-e2e"
        self.assertIn(gate, SOURCE)
        setup_index = SOURCE.index("make builder-setup-vm-e2e")
        plugin_index = SOURCE.index(gate)
        admin_index = SOURCE.index("run bootstrap_acceptance_administrator", plugin_index)
        self.assertLess(setup_index, plugin_index)
        self.assertLess(plugin_index, admin_index)
        invocation = SOURCE[setup_index:admin_index]
        for expected in (
            'HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory"',
            'HOMEKHELPER_VM_ROOT="$HOMEKHELPER_VM_ROOT"',
            'HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port"',
        ):
            self.assertIn(expected, invocation)

    def test_signed_plugin_install_cannot_reuse_or_omit_generation_identity(self) -> None:
        self.assertIn(
            "response.generation_id.is_nil()\n        || response.base_generation_id == Some(response.generation_id)",
            PLUGIN_BUILDER_SOURCE,
        )
        self.assertIn(
            "fn builder_install_response_rejects_nil_or_reused_generation_ids()",
            PLUGIN_BUILDER_SOURCE,
        )
        self.assertIn("[Uuid::nil(), base_generation_id]", PLUGIN_BUILDER_SOURCE)
        self.assertIn(
            "expected_generation_id.is_nil()\n        || base.is_some_and(|base| "
            "base.manifest.unsigned.id == expected_generation_id)",
            DAEMON_MAIN_SOURCE,
        )

    def test_focused_installer_candidate_is_fresh_pinned_and_under_tmp(self) -> None:
        self.assertIn(
            '"${TMPDIR:-/var/tmp}/homekhelper-verified-candidate.XXXXXXXX"',
            CANDIDATE_GATE,
        )
        self.assertIn("CARGO_BUILD_JOBS=1", CANDIDATE_GATE)
        self.assertIn("readonly verify_cpu=${allowed_cpus%%[-,]*}", CANDIDATE_GATE)
        self.assertIn('cpu() { nice -n 19 taskset -c "$verify_cpu" "$@"; }', CANDIDATE_GATE)
        self.assertIn('candidate_artifact.sh" create', CANDIDATE_GATE)
        self.assertIn('verified_install_vm_e2e.sh"', CANDIDATE_GATE)
        self.assertIn("command -v setfacl", CANDIDATE_GATE)

    def test_failed_step_preserves_output_and_stops_later_steps(self) -> None:
        runner = shell_function("run", "\n# The installer")
        formatter = shell_function("format_command_label", "\nrun()")
        for exit_code in (0, 7):
            with self.subTest(exit_code=exit_code), tempfile.TemporaryDirectory() as record:
                script = (
                    "set -euo pipefail\n"
                    f"record_directory={shlex.quote(record)}\n"
                    'results_file="$record_directory/results.tsv"\n'
                    "step_number=0\n"
                    f"{formatter}\n{runner}\n"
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
                    "vm_ssh_port=2222\n"
                    "ssh() { cat >/dev/null; printf %s "
                    f"{shlex.quote(response)}; }}\n"
                    f"{bootstrap}\nbootstrap_acceptance_administrator\n"
                )
                result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
                self.assertEqual(result.returncode, exit_code, result.stderr)

    def test_caddy_route_cookie_jar_lives_through_authenticated_cleanup(self) -> None:
        first_apply = CONTAINER_UI_GATE.index(
            "proxy_post 'vpn.reverse-proxy.caddy/operations/apply' '{}' >/dev/null"
        )
        browser_probe = CONTAINER_UI_GATE.index('python3 /tmp/homekhelper-ui-browser-e2e.py')
        route_remove = CONTAINER_UI_GATE.index(
            "proxy_post 'vpn.reverse-proxy/operations/remove'", browser_probe
        )
        final_apply = CONTAINER_UI_GATE.index(
            "proxy_post 'vpn.reverse-proxy.caddy/operations/apply' '{}' >/dev/null",
            route_remove,
        )
        cookie_removal = CONTAINER_UI_GATE.index('rm -f -- "$proxy_cookie_jar"', first_apply)
        self.assertLess(first_apply, browser_probe)
        self.assertLess(browser_probe, route_remove)
        self.assertLess(route_remove, final_apply)
        self.assertLess(final_apply, cookie_removal)


if __name__ == "__main__":
    unittest.main()
