.PHONY: check test security-audit api-e2e plugins-generation-e2e plugin-builder-service-e2e vm-provision install-vm-e2e verified-install-vm-e2e verified-install-aarch64-qemu-e2e verified-install-candidate-vm-e2e btrfs-vm-e2e container-btrfs-vm-e2e storage-roots-vm-e2e storage-mount-vm-e2e storage-migration-vm-e2e storage-migration-ui-vm-e2e podman-compose-migration-ui-vm-e2e compose-startup-recovery-vm-e2e snapshot-quiescence-vm-e2e snapshot-quiescence-vm-e2e-static container-removal-ui-vm-e2e luks-vm-e2e luks-boot-unlock-vm-e2e luks-recovery-browser-vm-e2e generation-vm-e2e buildd-vm-e2e buildd-activation-vm-e2e builder-setup-vm-e2e release-upgrade-vm-e2e tpm-vm-e2e tpm-host-e2e policy-vm-e2e tailnet-vm-e2e docker-vm-e2e docker-hub-store-browser-vm-e2e openvscode-vm-e2e wasm-component-vm-e2e webdav-vm-e2e shares-vm-e2e shares-browser-vm-e2e secrets-vm-e2e sftp-vm-e2e backup-smb-vm-e2e backup-removable-vm-e2e backup-s3-garage-vm-e2e ui-vm-e2e ui-candidate-vm-e2e sftp-workspace-ui-vm-e2e keycloak-oidc-vm-e2e kanidm-oidc-vm-e2e authentik-oidc-vm-e2e authentik-oidc-fixture-check passkey-vm-e2e recovery-vm-e2e nodes-three-vm-e2e traefik-vm-e2e linux-v0-acceptance vm-e2e run daemon ui generation perf format format-check packaging-check docs-check reproducibility-check release-preflight linux-ci-local
format:
	cargo fmt --all
	npm exec prettier -- --write "web/**/*.{js,css,html}"

format-check:
	cargo fmt --all -- --check
	npm exec prettier -- --check "web/**/*.{js,css,html}"

check:
	$(MAKE) format-check
	$(MAKE) docs-check
	$(MAKE) packaging-check
	cargo clippy --workspace --all-targets -- -D warnings -W clippy::undocumented_unsafe_blocks
	node tools/wit_ui_schema_fixture_test.mjs
	node --check web/app.js
	python3 tools/browser_cdp_test.py
	node tools/web_elevation_test.mjs
	node tools/oidc_provider_consent_ui_test.mjs
	node tools/browser_recovery_ui_test.mjs
	node tools/sftp_backup_recovery_ui_test.mjs
	node tools/s3_backup_recovery_ui_test.mjs
	node tools/stack_lifecycle_dependency_ui_test.mjs
	node tools/office_preview_ui_test.mjs
	node tools/ui_accessibility_test.mjs
	node tools/media_preview_accessibility_test.mjs
	node tools/docker_hub_store_ui_test.mjs
	node tools/compose_runtime_capability_ui_test.mjs
	node tools/container_device_access_ui_test.mjs
	node tools/apps_admin_acl_ui_test.mjs
	node tools/podman_compose_migration_orchestration_test.mjs
	node tools/compose_migration_cleanup_test.mjs
	node tools/file_upload_destination_ui_test.mjs
	node tools/file_context_menu_mobile_ui_test.mjs
	node tools/app_catalog_import_ui_test.mjs
	node tools/managed_volume_purge_ui_test.mjs
	node tools/plugin_component_tree_ui_test.mjs
	node tools/admin_ui_interaction_test.mjs
	node tools/admin_access_browser_fixture.mjs
	node tools/host_files_editor_ui_test.mjs
	node tools/acl_quick_access_a11y_ui_test.mjs
	node tools/file_acl_status_accessibility_ui_test.mjs
	node tools/system_power_ui_contract_test.mjs
	node tools/nodes_identity_mapping_ui_test.mjs

linux-ci-local:
	tools/linux_ci_local.sh

packaging-check:
	python3 tools/packaging_check.py
	bash tools/bootstrap_debian_test.sh
	bash tools/provision_debian13_btrfs_root_vm_test.sh
	bash tools/reproducible_archive_test.sh
	bash tools/installer_buildd_upgrade_test.sh
	bash tools/installer_recovery_test.sh
	bash tools/fedora_installer_entrypoint_test.sh
	python3 tools/installer_health_test.py
	bash tools/installed_diagnostics_test.sh
	bash tools/release_inputs_test.sh
	python3 tools/install_from_url_test.py
	bash tools/candidate_artifact_test.sh
	bash tools/verified_install_aarch64_qemu_test.sh
	bash tools/openvscode_diagnostics_test.sh
	bash tools/openvscode_offline_preflight_test.sh
	bash tools/ui_candidate_caddy_preflight_test.sh
	python3 tools/nodes_handover_contract_test.py

docs-check:
	python3 tools/docs_check.py

# Compare optimized daemon and generation-builder binaries from independent source directories.
reproducibility-check:
	python3 tools/reproducible_workflow_test.py
	bash tools/reproducible_build_check_test.sh
	bash tools/reproducible_remote_build_test.sh
	bash tools/reproducible_build_check.sh

# This is the safe, host-independent release gate.  Destructive/integration gates remain
# explicit opt-in commands documented in docs/operations/release-readiness.md.
release-preflight: check test security-audit perf

test:
	cargo test --workspace
	python3 tools/acceptance_harness_test.py
	python3 tools/nodes_websocket_diagnostic_test.py

security-audit:
	cargo audit

vm-provision:
	HOMEKHELPER_PROVISION_VM=1 tools/provision_debian13_vm.sh

install-vm-e2e:
	tools/install_vm_e2e.sh

# Exercises the signed production wrapper and tamper non-mutation in an existing disposable VM.
verified-install-vm-e2e:
	tools/verified_install_vm_e2e.sh

# Signed Debian 13 ARM64/QEMU TCG test. Requires a prepared native artifact directory and QCOW2.
verified-install-aarch64-qemu-e2e:
	tools/verified_install_aarch64_qemu_e2e.sh

verified-install-candidate-vm-e2e:
	tools/verified_install_candidate_vm_e2e.sh

btrfs-vm-e2e:
	tools/btrfs_vm_e2e.sh

container-btrfs-vm-e2e:
	tools/container_btrfs_vm_e2e.sh

storage-roots-vm-e2e:
	HOMEKHELPER_RUN_STORAGE_ROOTS_VM_E2E=1 tools/storage_roots_vm_e2e.sh

storage-mount-vm-e2e:
	HOMEKHELPER_RUN_STORAGE_MOUNT_VM_E2E=1 HOMEKHELPER_STORAGE_MOUNT_FS=ext4 bash tools/storage_mount_vm_e2e.sh
	HOMEKHELPER_RUN_STORAGE_MOUNT_VM_E2E=1 HOMEKHELPER_STORAGE_MOUNT_FS=btrfs bash tools/storage_mount_vm_e2e.sh
	HOMEKHELPER_RUN_STORAGE_MOUNT_VM_E2E=1 HOMEKHELPER_STORAGE_MOUNT_FS=ntfs3 bash tools/storage_mount_vm_e2e.sh

storage-migration-vm-e2e:
	HOMEKHELPER_RUN_STORAGE_MIGRATION_VM_E2E=1 tools/storage_migration_vm_e2e.sh

# Runs the real Apps editor/API/runtime migration against the installed signed candidate.
# The test creates two sparse guest-local images and never formats a host device.
storage-migration-ui-vm-e2e:
	HOMEKHELPER_RUN_STORAGE_MIGRATION_UI_VM_E2E=1 tools/storage_migration_ui_vm_e2e.sh

# Reuse an installed signed-candidate Debian guest; formats only generated loop images inside it.
podman-compose-migration-ui-vm-e2e:
	HOMEKHELPER_RUN_PODMAN_COMPOSE_MIGRATION_UI_VM_E2E=1 tools/podman_compose_migration_ui_vm_e2e.sh

# Crash only homekhelperd in the disposable guest, then verify systemd resumes a staged
# multi-container Podman migration. The signed candidate and preloaded guest image are required.
compose-startup-recovery-vm-e2e:
	HOMEKHELPER_RUN_COMPOSE_STARTUP_RECOVERY_VM_E2E=1 tools/compose_startup_recovery_vm_e2e.sh

# Crash the signed candidate privileged helper while a Podman/Btrfs snapshot is journaled.
# Starts only the prepared Debian/Btrfs fixture as one-vCPU QCOW2 overlays with loopback SSH.
snapshot-quiescence-vm-e2e:
	HOMEKHELPER_RUN_SNAPSHOT_QUIESCENCE_VM_E2E=1 tools/snapshot_quiescence_vm_e2e.sh

snapshot-quiescence-vm-e2e-static:
	bash -n tools/snapshot_quiescence_vm_e2e.sh
	python3 -c 'import ast; ast.parse(open("tools/snapshot_quiescence_vm_e2e.py", encoding="utf-8").read())'
	python3 tools/acceptance_harness_test.py -k snapshot_quiescence_vm_gate

# Run individual Docker/Podman workload-removal UI checks in an already-running Debian 13 KVM VM.
# Requires HOMEKHELPER_VM_ROOT, HOMEKHELPER_VM_ADMIN_PASSWORD, and a preloaded digest-pinned image.
container-removal-ui-vm-e2e:
	HOMEKHELPER_RUN_CONTAINER_REMOVAL_UI_VM_E2E=1 tools/container_removal_ui_vm_e2e.sh

# Exercise the installed signed candidate's real Traefik file provider and rollback in Debian.
traefik-vm-e2e:
	HOMEKHELPER_RUN_TRAEFIK_VM_E2E=1 tools/traefik_vm_e2e.sh

luks-vm-e2e:
	HOMEKHELPER_RUN_LUKS_VM_E2E=1 tools/luks_vm_e2e.sh

luks-boot-unlock-vm-e2e:
	HOMEKHELPER_RUN_LUKS_BOOT_UNLOCK_VM_E2E=1 tools/luks_boot_unlock_vm_e2e.sh

# Run the real recovery-key browser workflow inside the configured disposable Debian VM.
# Root SSH is pinned to the loopback guest; the password is read from a mode-0600 file.
luks-recovery-browser-vm-e2e:
	@test -n "$$HOMEKHELPER_EXPECTED_DAEMON_SHA256" || { echo "HOMEKHELPER_EXPECTED_DAEMON_SHA256 is required" >&2; exit 2; }
	@test -n "$$HOMEKHELPER_VM_ROOT" || { echo "HOMEKHELPER_VM_ROOT is required" >&2; exit 2; }
	tools/luks_recovery_browser_vm_e2e.sh

generation-vm-e2e:
	tools/generation_vm_e2e.sh

buildd-vm-e2e:
	tools/buildd_vm_e2e.sh

# Exercise the installed buildd sandbox against the real Debian Btrfs state subvolume, then
# restore that subvolume from a test-only snapshot. The fixture refuses to overlap container work.
buildd-activation-vm-e2e:
	HOMEKHELPER_RUN_BUILDD_ACTIVATION_VM_E2E=1 tools/buildd_activation_vm_e2e.sh

# Join the real plugin-install API and corec builder fixture to the installed systemd buildd
# worker, signed-generation activation, daemon health gate, and persisted completed job receipt.
plugin-buildd-activation-vm-e2e:
	HOMEKHELPER_RUN_PLUGIN_BUILDD_ACTIVATION_E2E=1 tools/plugin_builder_activation_vm_e2e.sh

# Exercise the signed optional builder server bootstrap and activation rollback in Debian.
builder-setup-vm-e2e:
	HOMEKHELPER_RUN_BUILDER_SETUP_VM_E2E=1 tools/builder_setup_vm_e2e.sh

# This is intentionally an alias rather than a second test: the generation VM gate transfers a
# digest-verified, source-free release archive, activates an earlier signed generation, then
# proves a candidate recovery rollback on Btrfs.
release-upgrade-vm-e2e:
	tools/generation_vm_e2e.sh

tpm-vm-e2e:
	tools/tpm_vm_e2e.sh

tpm-host-e2e:
	tools/tpm_host_e2e.sh

policy-vm-e2e:
	tools/policy_vm_e2e.sh

tailnet-vm-e2e:
	tools/tailnet_vm_e2e.sh

docker-vm-e2e:
	tools/docker_vm_e2e.sh

docker-hub-store-browser-vm-e2e:
	tools/docker_hub_store_browser_vm_e2e.sh

openvscode-vm-e2e:
	HOMEKHELPER_RUN_OPENVSCODE_RUNTIME_VM_E2E=1 bash tools/openvscode_runtime_vm_runner.sh

wasm-component-vm-e2e:
	HOMEKHELPER_RUN_WASM_COMPONENT_VM_E2E=1 tools/wasm_component_systemd_vm_e2e.sh

ui-vm-e2e:
	tools/ui_vm_e2e.sh

# Run the existing authenticated Chromium suite against a verified, fresh candidate daemon in
# an isolated temporary state directory inside the disposable Debian guest.
ui-candidate-vm-e2e:
	HOMEKHELPER_RUN_UI_CANDIDATE_VM_E2E=1 tools/ui_vm_e2e.sh

sftp-workspace-ui-vm-e2e:
	HOMEKHELPER_RUN_SFTP_WORKSPACE_UI_VM_E2E=1 bash tools/sftp_workspace_ui_vm_e2e.sh

webdav-vm-e2e:
	tools/webdav_vm_e2e.sh

shares-vm-e2e:
	tools/shares_vm_e2e.sh

shares-browser-vm-e2e:
	HOMEKHELPER_RUN_SAMBA_BROWSER_E2E=1 tools/shares_vm_e2e.sh

secrets-vm-e2e:
	tools/secrets_vm_e2e.sh

sftp-vm-e2e:
	tools/sftp_vm_e2e.sh

backup-smb-vm-e2e:
	tools/backup_smb_vm_e2e.sh

backup-removable-vm-e2e:
	HOMEKHELPER_BACKUP_REMOVABLE_VM_E2E=1 tools/backup_removable_vm_e2e.sh

backup-s3-garage-vm-e2e:
	tools/backup_s3_garage_vm_e2e.sh

keycloak-oidc-vm-e2e:
	tools/keycloak_oidc_vm_e2e.sh

kanidm-oidc-vm-e2e:
	tools/kanidm_oidc_vm_e2e.sh

oidc-provider-vm-e2e:
	tools/oidc_provider_vm_e2e.sh

authentik-oidc-vm-e2e:
	tools/authentik_oidc_vm_e2e.sh

# This validates the checked-in, loopback-only Authentik fixture.  It does not start containers.
# See docs/development/authentik-oidc-fixture.md for the explicitly opt-in runtime procedure.
authentik-oidc-fixture-check:
	python3 tools/authentik_oidc_fixture_validate.py

passkey-vm-e2e:
	tools/passkey_vm_e2e.sh

recovery-vm-e2e:
	tools/recovery_vm_e2e.sh

nodes-three-vm-e2e:
	tools/nodes_three_vm_e2e.sh

# Explicitly opt-in only: this composes the disposable-VM and isolated three-node final lab.
linux-v0-acceptance:
	tools/linux_v0_acceptance.sh

vm-e2e: install-vm-e2e policy-vm-e2e docker-vm-e2e webdav-vm-e2e shares-vm-e2e secrets-vm-e2e ui-vm-e2e

api-e2e:
	cargo build -p homekhelperd
	python3 tools/api_e2e.py

plugins-generation-e2e:
	cargo build --release -p homekhelperd
	cargo build -p corec
	python3 tools/plugins_generation_e2e.py

# Run as root in an isolated Linux guest: exercise the real corec service and daemon client on loopback.
plugin-builder-service-e2e:
	nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 cargo build --locked -p homekhelperd -p corec
	nice -n 19 taskset -c 2 python3 tools/builder_service_install_e2e.py

run daemon:
	cargo run -p homekhelperd

generation:
	test -n "$(SIGNING_KEY)"
	cargo build --release -p homekhelperd
	cargo run -p corec -- build --signing-key "$(SIGNING_KEY)"

perf:
	cargo build --release -p homekhelperd
	python3 tools/perf_budget.py --enforce
