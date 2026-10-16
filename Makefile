.PHONY: check test security-audit api-e2e plugins-generation-e2e vm-provision install-vm-e2e btrfs-vm-e2e container-btrfs-vm-e2e generation-vm-e2e buildd-vm-e2e release-upgrade-vm-e2e tpm-vm-e2e tpm-host-e2e policy-vm-e2e tailnet-vm-e2e docker-vm-e2e webdav-vm-e2e shares-vm-e2e secrets-vm-e2e sftp-vm-e2e backup-smb-vm-e2e ui-vm-e2e keycloak-oidc-vm-e2e kanidm-oidc-vm-e2e authentik-oidc-vm-e2e authentik-oidc-fixture-check passkey-vm-e2e recovery-vm-e2e nodes-three-vm-e2e linux-v0-acceptance vm-e2e run daemon ui generation perf format format-check packaging-check docs-check release-preflight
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
	node --check web/app.js

packaging-check:
	python3 tools/packaging_check.py

docs-check:
	python3 tools/docs_check.py

# This is the safe, host-independent release gate.  Destructive/integration gates remain
# explicit opt-in commands documented in docs/operations/release-readiness.md.
release-preflight: check test security-audit perf

test:
	cargo test --workspace
	python3 tools/acceptance_harness_test.py

security-audit:
	cargo audit

vm-provision:
	HOMEKHELPER_PROVISION_VM=1 tools/provision_debian13_vm.sh

install-vm-e2e:
	tools/install_vm_e2e.sh

btrfs-vm-e2e:
	tools/btrfs_vm_e2e.sh

container-btrfs-vm-e2e:
	tools/container_btrfs_vm_e2e.sh

generation-vm-e2e:
	tools/generation_vm_e2e.sh

buildd-vm-e2e:
	tools/buildd_vm_e2e.sh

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

ui-vm-e2e:
	tools/ui_vm_e2e.sh

webdav-vm-e2e:
	tools/webdav_vm_e2e.sh

shares-vm-e2e:
	tools/shares_vm_e2e.sh

secrets-vm-e2e:
	tools/secrets_vm_e2e.sh

sftp-vm-e2e:
	tools/sftp_vm_e2e.sh

backup-smb-vm-e2e:
	tools/backup_smb_vm_e2e.sh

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

run daemon:
	cargo run -p homekhelperd

generation:
	test -n "$(SIGNING_KEY)"
	cargo build --release -p homekhelperd
	cargo run -p corec -- build --signing-key "$(SIGNING_KEY)"

perf:
	cargo build --release -p homekhelperd
	python3 tools/perf_budget.py --enforce
