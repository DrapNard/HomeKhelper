#!/usr/bin/env python3
"""Validate security invariants in checked-in service installation templates."""

from __future__ import annotations

import configparser
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def check_systemd() -> None:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    parser.read(ROOT / "packaging/systemd/homekhelperd.service")
    service = parser["Service"]
    expected = {
        "User": "homekhelper",
        "Group": "homekhelper",
        "UMask": "0077",
        "NoNewPrivileges": "yes",
        "CapabilityBoundingSet": "",
        "RemoveIPC": "yes",
        "PrivateDevices": "yes",
        "ProtectSystem": "strict",
        "ProtectHome": "yes",
        "ProtectClock": "yes",
        "ProtectProc": "invisible",
        "RestrictNamespaces": "yes",
        "RestrictRealtime": "yes",
        "SystemCallArchitectures": "native",
        "StateDirectory": "homekhelper",
        # Storage providers mount in the host namespace. The daemon must receive those mount
        # events while keeping its own mount changes private to the service.
        "MountFlags": "slave",
        "SystemCallFilter": "~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap",
    }
    for key, value in expected.items():
        if service.get(key) != value:
            raise RuntimeError(f"systemd unit must set {key}={value}")
    if "root" in service.get("User", "").lower() or "root" in service.get("Group", "").lower():
        raise RuntimeError("systemd daemon must not run as root")
    if "HOMEKHELPER_DEV_BOOTSTRAP_AUTH" in service.get("Environment", ""):
        raise RuntimeError("systemd unit must not enable development bootstrap authentication")
    if "HOMEKHELPER_POWER_RUNTIME=true" not in service.get("Environment", ""):
        raise RuntimeError(
            "installed Linux daemon must expose typed host power operations through the privileged helper"
        )
    daemon_unit = (ROOT / "packaging/systemd/homekhelperd.service").read_text()
    startup_steps = [
        "ExecStartPre=+/usr/bin/corec recover-systemd-activation",
        "ExecStartPre=+/usr/bin/homekhelper-generation-resolver",
    ]
    startup_positions = [daemon_unit.find(step) for step in startup_steps]
    if any(position < 0 for position in startup_positions) or startup_positions != sorted(startup_positions):
        raise RuntimeError("systemd must recover activation before creating the root-resolved runtime daemon link")
    if service.get("ExecStart") != "/usr/bin/homekhelper-generation-resolver --execute":
        raise RuntimeError("systemd unit must use the fixed generation resolver executable")

    parser.read(ROOT / "packaging/systemd/homekhelper-buildd@.service")
    buildd = parser["Service"]
    expected_buildd = {
        "Type": "oneshot",
        "User": "root",
        "Group": "root",
        "ExecStart": "/usr/bin/homekhelper-buildd %i",
        "TimeoutStartSec": "15min",
        "Restart": "on-abnormal",
        "RestartSec": "3s",
    }
    for key, value in expected_buildd.items():
        if buildd.get(key) != value:
            raise RuntimeError(f"buildd unit must set {key}={value}")
    if buildd.get("IPAddressDeny") != "any" or buildd.get("IPAddressAllow") != "localhost":
        raise RuntimeError("buildd must deny network egress except for its loopback health gate")
    buildd_write_paths = set(buildd.get("ReadWritePaths", "").split())
    if buildd.get("ProtectSystem") != "strict" or buildd_write_paths != {"/var/lib"}:
        raise RuntimeError(
            "buildd must retain strict system protection and allow /var/lib as a whole for atomic Btrfs rollback"
        )
    buildd_unit = (ROOT / "packaging/systemd/homekhelper-buildd@.service").read_text()
    if "[Install]" in buildd_unit or "WantedBy=" in buildd_unit:
        raise RuntimeError("buildd must remain a per-job unit, not a boot-enabled service")
    installer = (ROOT / "packaging/install-debian.sh").read_text()
    if "systemctl enable homekhelper-buildd@" in installer:
        raise RuntimeError("the installer must not enable the per-job buildd template at boot")
    verify_block = installer.split("systemd-analyze verify", 1)[1].split("\nif [[", 1)[0]
    if '"$unit_directory/homekhelper-buildd@.service"' not in verify_block:
        raise RuntimeError("Debian installer must validate the signed-generation worker unit")
    release_verifier = (ROOT / "packaging/verify-release.sh").read_text()
    if "packaging/systemd/homekhelper-buildd@.service" not in release_verifier:
        raise RuntimeError("signed release verifier must require the generation worker unit")


def check_component_worker_systemd() -> None:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    parser.read(ROOT / "packaging/systemd/homekhelperd.service")
    daemon = parser["Service"]
    if daemon.get("MemoryDenyWriteExecute") != "yes":
        raise RuntimeError("component support must preserve daemon W^X enforcement")
    if "homekhelper-wasm-component-worker.socket" in daemon.get("Wants", "") \
        or "homekhelper-wasm-component-worker.socket" in daemon.get("After", ""):
        raise RuntimeError("the default daemon unit must not depend on the optional component worker")
    if "HOMEKHELPER_WASM_COMPONENT_SOCKET=/run/homekhelper/wasm-component.sock" not in daemon.get(
        "Environment", ""
    ):
        raise RuntimeError("daemon and component worker socket paths must match")
    daemon_unit = (ROOT / "packaging/systemd/homekhelperd.service").read_text()
    if "PrivateTmp=yes" not in daemon_unit or "/run/homekhelper-wasm-auth" not in daemon_unit:
        raise RuntimeError("WASM authorization must use a shared runtime path despite PrivateTmp")
    if "ReadWritePaths=/run/homekhelper-wasm-auth" not in daemon_unit:
        raise RuntimeError("daemon may write only to the dedicated WASM authorization directory")
    installer = (ROOT / "packaging/install-debian.sh").read_text()
    if "groupadd --system homekhelper-wasm-auth" not in installer:
        raise RuntimeError("installer must create the dedicated WASM authorization group")

    worker_parser = configparser.ConfigParser(interpolation=None, strict=False)
    worker_parser.optionxform = str
    worker_parser.read(ROOT / "packaging/systemd/homekhelper-wasm-component-worker.service")
    worker = worker_parser["Service"]
    expected_worker = {
        "Type": "simple",
        "User": "homekhelper-wasm",
        "Group": "homekhelper-wasm",
        "SupplementaryGroups": "homekhelper-wasm-auth",
        "ExecStart": "/usr/bin/homekhelper-wasm-component-worker --socket-worker",
        "Restart": "no",
        "TimeoutStopSec": "5s",
        "MemoryDenyWriteExecute": "no",
        "MemoryMax": "512M",
        "TasksMax": "4",
        "RestrictAddressFamilies": "AF_UNIX",
        "PrivateNetwork": "yes",
        "NoNewPrivileges": "yes",
        "CapabilityBoundingSet": "",
    }
    for key, value in expected_worker.items():
        if worker.get(key) != value:
            raise RuntimeError(f"isolated component worker must set {key}={value}")
    if worker.get("PrivateTmp") != "yes":
        raise RuntimeError("component worker must retain PrivateTmp isolation")
    if worker_parser.has_section("Install"):
        raise RuntimeError("component worker must not be enabled directly; enable its socket unit only")

    parser.read(ROOT / "packaging/systemd/homekhelper-wasm-component-worker.socket")
    socket = parser["Socket"]
    if socket.get("ListenStream") != "/run/homekhelper/wasm-component.sock":
        raise RuntimeError("component worker socket path does not match the daemon")
    if socket.get("SocketGroup") != "homekhelper" or socket.get("SocketMode") != "0660":
        raise RuntimeError("component worker socket must grant access only to the daemon group")
    if socket.get("Service") != "homekhelper-wasm-component-worker.service":
        raise RuntimeError("component socket must activate the isolated worker service")

    parser.read(ROOT / "packaging/systemd/homekhelper-privileged.service")
    helper = parser["Service"]
    if helper.get("RuntimeDirectoryMode") != "0750":
        raise RuntimeError("privileged runtime socket parent permissions must remain restricted")
    if helper.get("ExecStartPre") != (
        "+/usr/bin/install --directory --owner=homekhelper "
        "--group=homekhelper-wasm-auth --mode=2750 /run/homekhelper-wasm-auth"
    ):
        raise RuntimeError("helper must provision the root-protected WASM authorization directory")


def read_rust_tree(relative_dir: str) -> str:
    root = ROOT / relative_dir
    return "\n".join(path.read_text() for path in sorted(root.rglob("*.rs")))


def check_optional_builder_deployment() -> None:
    """Keep the generation worker narrow and verify public GitHub plugin release digests."""
    worker = (ROOT / "packaging/systemd/homekhelper-buildd@.service").read_text()
    for required in (
        "ExecStart=/usr/bin/homekhelper-buildd %i",
        "EnvironmentFile=-/etc/homekhelper/builder-client.env",
        "User=root",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "IPAddressDeny=any",
        "IPAddressAllow=localhost",
        "ReadWritePaths=/var/lib",
    ):
        if required not in worker:
            raise RuntimeError(f"generation worker is missing its restricted service boundary: {required}")

    installer = (ROOT / "packaging/install-debian.sh").read_text()
    if "homekhelper-buildd@.service" not in installer or "homekhelper-buildd" not in installer:
        raise RuntimeError("Debian installation must include the generation deployment worker")
    release_verifier = (ROOT / "packaging/verify-release.sh").read_text()
    for unit_name, target in (
        ("homekhelper-core-release-refresh@.service", "linux-x86_64"),
        ("homekhelper-core-release-refresh-arm64@.service", "linux-aarch64"),
    ):
        unit = (ROOT / "packaging/systemd" / unit_name).read_text()
        for required in (
            f"ExecStart=/usr/bin/corec refresh-core-release --tag %i --target {target}",
            "ProtectSystem=strict",
            "ReadWritePaths=/etc/homekhelper",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        ):
            if required not in unit:
                raise RuntimeError(f"{unit_name} is missing the fixed release-refresh boundary: {required}")
        if "IPAddressDeny=" in unit or "IPAddressAllow=" in unit:
            raise RuntimeError(f"{unit_name} must allow the fixed GitHub HTTPS refresh request")
        if unit_name not in installer or unit_name not in release_verifier:
            raise RuntimeError(f"release refresh unit {unit_name} must be installed and packaged")
    for unit_name, target in (
        ("homekhelper-core-release-prepare@.service", "linux-x86_64"),
        ("homekhelper-core-release-prepare-arm64@.service", "linux-aarch64"),
    ):
        unit = (ROOT / "packaging/systemd" / unit_name).read_text()
        for required in (
            "prepare-core-release",
            target,
            "ProtectSystem=strict",
            "CapabilityBoundingSet=",
            "ReadWritePaths=/var/lib/homekhelper-privileged/core-release-prepared",
            "ReadOnlyPaths=/var/lib/homekhelper-generations /etc/homekhelper/core-release.snapshot.json",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        ):
            if required not in unit:
                raise RuntimeError(f"{unit_name} is missing the fixed release-preparation boundary: {required}")
        if "/var/lib/homekhelper/build-inbox" in unit:
            raise RuntimeError(f"{unit_name} must not write into the daemon-owned build inbox")
        if unit_name not in installer or unit_name not in release_verifier:
            raise RuntimeError(f"release preparation unit {unit_name} must be installed and packaged")
    plugin_builder = ROOT / "crates/homekhelper-daemon/src/plugin_builder.rs"
    if not plugin_builder.is_file():
        raise RuntimeError("the daemon must include its authenticated local plugin build client")
    builder_client = plugin_builder.read_text()
    if "verify_response_artifact" not in builder_client or "BuilderAttestation" not in builder_client:
        raise RuntimeError("the daemon must validate local builder output before staging")

    api = read_rust_tree("crates/homekhelper-api/src")
    for required in (
        '"install_available": configured',
        '"configured": configured',
        "GitHub-verified plugin build service",
    ):
        if required not in api:
            raise RuntimeError(f"plugin update API status must reflect the configured verifier: {required}")

    generation_worker = (ROOT / "tools/homekhelper-buildd/src/main.rs").read_text()
    if 'OsStr::new("verify")' not in generation_worker:
        raise RuntimeError("generation worker must ask corec to verify payload digests before install")
    for required in (
        'OsStr::new("verify-plugin-releases")',
        'OsStr::new("--catalog-snapshot")',
        'OsStr::new("--base-generation-root")',
        "HOMEKHELPER_PLUGIN_BUILDER_CATALOG_SHA256",
    ):
        if required not in generation_worker:
            raise RuntimeError(f"root generation worker must independently check plugin provenance: {required}")
    plugin_client = (ROOT / "crates/homekhelper-daemon/src/plugin_builder.rs").read_text()
    for required in (
        "verify_github_release_provenance",
        "fetch_plugin_catalog",
        "catalog_sha256: &catalog.sha256",
        "client-pinned catalog entry",
        "https://api.github.com/repos/{}/releases/tags/{}",
        "GitHub Release asset digest, tag, or size does not match the plugin manifest",
    ):
        if required not in plugin_client:
            raise RuntimeError(f"daemon must independently verify plugin release provenance: {required}")

    corec = read_rust_tree("tools/corec/src")
    for required in (
        "https://api.github.com/repos/{repository}/releases/tags/{release_tag}",
        "GitHub release asset digest does not match the pinned plugin payload",
        "downloaded plugin asset does not match GitHub's published SHA-256 digest",
        "fetch_and_verify_plugin_catalog_snapshot",
        "verify_generation_plugins_against_catalog_snapshot",
        "source payload for {} {} at its pinned GitHub commit",
    ):
        if required not in corec:
            raise RuntimeError(f"corec must enforce GitHub release digest verification: {required}")

    setup = (ROOT / "packaging/homekhelper-builder-setup.sh").read_text()
    for required in (
        "--catalog-url IMMUTABLE_GITHUB_CATALOG_URL",
        "--base-generation DIRECTORY",
        "corec builder-import-base \"$base_generation\"",
        "HOMEKHELPER_BUILDER_REGISTRY_URL=$catalog_url",
        "HOMEKHELPER_BUILDER_BOOTSTRAP_BASE_GENERATION_ID=$base_id",
        "HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token",
    ):
        if required not in setup:
            raise RuntimeError(f"builder provisioning must match the hash-only setup contract: {required}")
    for retired in (
        "--generation-key",
        "--registry-key",
        "--response-public-key",
        "--trusted-public-key",
        "systemd-creds",
    ):
        if retired in setup:
            raise RuntimeError(f"builder provisioning must not require signing authority material: {retired}")
    client_setup = setup.split("    client)\n", 1)[1].split("    client-remove)\n", 1)[0]
    if "HOMEKHELPER_PLUGIN_BUILDER_PUBLIC_KEY" in client_setup:
        raise RuntimeError("new builder clients must not configure the retired response-signing key")
    for required in (
        "--catalog-url) (($# >= 2)) || usage; catalog_url=$2; shift 2 ;;",
        "validate_catalog_url \"$catalog_url\"",
        "HOMEKHELPER_PLUGIN_BUILDER_CATALOG_URL=$catalog_url",
        "HOMEKHELPER_PLUGIN_BUILDER_CATALOG_SHA256=$catalog_sha256",
        "builder-catalog.snapshot.json",
        "client-refresh-catalog)",
    ):
        if required not in client_setup:
            raise RuntimeError(f"plugin builder client must pin the same immutable catalog: {required}")

    builder_unit = (ROOT / "packaging/systemd/homekhelper-builder.service").read_text()
    if "LoadCredential" in builder_unit or "SIGNING_KEY" in builder_unit:
        raise RuntimeError("hash-only builder unit must not load generation or response signing keys")

def check_privileged_systemd() -> None:
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read(ROOT / "packaging/systemd/homekhelper-privileged.service")
    service = parser["Service"]
    expected = {
        "User": "root",
        "Group": "homekhelper",
        "UMask": "0007",
        "RuntimeDirectory": "homekhelper",
        "RuntimeDirectoryMode": "0750",
        # The helper starts deliberately reviewed rootful OCI runtimes. runc needs to establish
        # capabilities and namespaces inside the workload; the typed helper protocol remains the
        # host-side authority boundary, so these values must match the documented service unit.
        "NoNewPrivileges": "no",
        "RemoveIPC": "yes",
        "PrivateTmp": "no",
        "PrivateDevices": "no",
        "ProtectSystem": "no",
        "ProtectHome": "no",
        "ProtectClock": "yes",
        "ProtectControlGroups": "no",
        "ProtectProc": "invisible",
        "ProtectKernelTunables": "no",
        "ProtectHostname": "no",
        "RestrictNamespaces": "no",
        "RestrictRealtime": "yes",
        "SystemCallArchitectures": "native",
        "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        "SystemCallFilter": "~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap",
    }
    for key, value in expected.items():
        if service.get(key) != value:
            raise RuntimeError(f"privileged systemd unit must set {key}={value}")
    command = service.get("ExecStart", "")
    if command != (
        "/usr/bin/homekhelper-privileged serve --socket /run/homekhelper/privileged.sock "
        "--allowed-user homekhelper"
    ):
        raise RuntimeError(
            "privileged systemd unit must start only the fixed helper socket for the daemon account"
        )
    # files.host and the reviewed rootful container adapters need the real host mount namespace;
    # a ReadWritePaths allowlist would not constrain anything while ProtectSystem=no and would
    # misleadingly imply it did. The helper must therefore keep this unset and enforce its typed
    # path validation itself.
    if service.get("ReadWritePaths") not in (None, ""):
        raise RuntimeError("host-files helper must not claim a partial ReadWritePaths sandbox")
    if service.get("ExecStartPost") != "/usr/bin/homekhelper-privileged restore-startup-state":
        raise RuntimeError("privileged helper must restore owned startup firewall and storage state")
    unit = parser["Unit"]
    if not {"netfilter-persistent.service", "nftables.service"}.issubset(
        set(unit.get("After", "").split())
    ):
        raise RuntimeError("privileged helper must restore owned firewall state after distro firewall services")


def check_webdav_systemd() -> None:
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read(ROOT / "packaging/systemd/homekhelper-webdav.service")
    unit = parser["Unit"]
    service = parser["Service"]
    if unit.get("ConditionPathExists") != "/etc/homekhelper/webdav.json":
        raise RuntimeError("WebDAV sidecar must require its typed configuration file")
    expected = {
        "User": "homekhelper",
        "Group": "homekhelper",
        "UMask": "0077",
        "NoNewPrivileges": "yes",
        "RemoveIPC": "yes",
        "PrivateTmp": "yes",
        "PrivateDevices": "yes",
        "ProtectSystem": "full",
        "ProtectHome": "yes",
        "ProtectClock": "yes",
        "ProtectProc": "invisible",
        "RestrictNamespaces": "yes",
        "RestrictRealtime": "yes",
        "SystemCallArchitectures": "native",
        "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
        "ReadWritePaths": "/var/lib/homekhelper /srv/homekhelper/shares",
        "SystemCallFilter": "~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap",
    }
    for key, value in expected.items():
        if service.get(key) != value:
            raise RuntimeError(f"WebDAV systemd unit must set {key}={value}")
    if "root" in service.get("User", "").lower() or "root" in service.get("Group", "").lower():
        raise RuntimeError("WebDAV sidecar must not run as root")
    if service.get("ExecStart") != (
        "/usr/bin/homekhelper-webdav --config /etc/homekhelper/webdav.json "
        "--managed-share-root /srv/homekhelper/shares "
        "--state-path /var/lib/homekhelper/homekhelper.db --listen 127.0.0.1:9844"
    ):
        raise RuntimeError("WebDAV systemd unit must use the fixed loopback sidecar command")


def check_debian_installer() -> None:
    installer = (ROOT / "packaging/install-debian.sh").read_text()
    required = (
        "set -euo pipefail",
        "--allow-unsupported-filesystem",
        "HomeKhelper managed state requires Btrfs",
        'btrfs subvolume create "$state_directory"',
        "exists but is not a Btrfs subvolume",
        "btrfs-progs is required for a Btrfs installation",
        "the ACL tools are required for managed Btrfs backup snapshots",
        "libssl.so.3",
        "the HomeKhelper release requires the OpenSSL 3 runtime (libssl.so.3)",
        "this installer supports Debian 13, Fedora and Arch Linux only",
        "SELinux enforcing mode needs a reviewed HomeKhelper policy, which is not shipped in this release",
        "python3 is required for structured health checks and installation diagnostics",
        "--artifacts must be a non-symbolic-link directory",
        "missing executable artifact",
        "systemd-analyze verify",
        "systemctl daemon-reload",
        "homekhelper-generation-resolver",
        "homectl corec",
        "homekhelper-diagnostics",
        "readonly generation_directory='/var/lib/homekhelper-generations'",
        "readonly privileged_state_directory='/var/lib/homekhelper-privileged'",
        "validate_root_0700_directory \"$privileged_state_directory\" true",
        "mv -- \"$legacy_container_directory\" \"$destination\"",
        "homekhelper-container-root-migration-v1",
        "both legacy and new container roots exist; preserve both",
        "install --directory --owner root --group root --mode 0755 \"$generation_directory\"",
        "ensure_root_managed_directory /var/lib/homekhelper-snapshots",
        "install --directory --owner \"$service_user\" --group \"$service_group\" --mode 0700 \"$state_directory\"",
        "install --directory --owner \"$service_user\" --group \"$service_group\" --mode 0750 \"$share_directory\"",
        "install --directory --owner root --group root --mode 0755 /etc/samba/homekhelper.d /etc/exports.d",
        "systemctl restart homekhelper-privileged.service",
        "systemctl restart homekhelperd.service",
        'recovery_helper="$template_directory/recover-debian-install.sh"',
        '"$recovery_helper" --recover',
        "format homekhelper-installer-recovery-v2",
        "homekhelper-luks-boot@.service",
        "homekhelper-luks-boot@*.service",
        "systemctl list-unit-files --type=service --no-legend 'homekhelper-luks-boot@*.service'",
        "systemctl list-units --all --type=service --no-legend 'homekhelper-luks-boot@*.service'",
        "Preserved recovery snapshot:",
        "install_atomically \"$recovery_helper\" \"$recovery_target\" 0755",
        'readonly rollback_staging_directory=$(mktemp -d /var/tmp/.homekhelper-installer-staging.XXXXXXXX)',
        'cp -a -- "$target" "$rollback_staging_directory/$key"',
        'mv -T -- "$rollback_staging_directory" "$rollback_directory"',
        'printf \'%s  usr/lib/homekhelper/%s\\n\' "$digest" "$helper"',
        'for helper in recover-debian-install.sh installer-health.sh; do',
        'install_atomically "$diagnostics_source" "$diagnostics_target" 0755',
        "usr/bin/homekhelper-diagnostics",
        'rm -rf -- "$rollback_directory"',
        'refusing to replace a symbolic-link install destination',
        "HomeKhelper installer rollback restored the previous files and service state.",
        'cmp --silent -- "${target_sources[$target]}" "$target"',
    )
    for expected in required:
        if expected not in installer:
            raise RuntimeError(f"Debian installer is missing required safety invariant: {expected}")
    snapshots_prepare = installer.index("ensure_root_managed_directory /var/lib/homekhelper-snapshots")
    unit_verify = installer.index('systemd-analyze verify "$unit_directory/homekhelperd.service"')
    if snapshots_prepare > unit_verify:
        raise RuntimeError("installer must prepare the root-owned Btrfs snapshot directory before systemd verification")
    managed_directory_validator = installer.split("ensure_root_managed_directory() {", 1)[1].split("\n}", 1)[0]
    for invariant in (
        "[[ -d /var/lib && ! -L /var/lib ]]",
        "stat --format '%u' /var/lib",
        "install --directory --owner root --group root --mode 0700 \"$directory\"",
        "! -L $directory",
        "stat --format '%u' \"$directory\"",
        "(8#$mode & 0022) == 0",
    ):
        if invariant not in managed_directory_validator:
            raise RuntimeError(f"managed snapshot directory validation is missing {invariant}")
    health_start = installer.index("wait_for_daemon_health() {")
    health_end = installer.index("\n}", health_start)
    health_check = installer[health_start:health_end]
    if "return 1" not in health_check or "\n    exit " in health_check or "\n    fail " in health_check:
        raise RuntimeError(
            "daemon health checker must return failure so the installer EXIT rollback can finish"
        )
    if 'homekhelper_health_json_is_ok "$health"' not in health_check:
        raise RuntimeError("installer must parse the complete daemon health JSON before committing")
    recovery_helper = (ROOT / "packaging/recover-debian-install.sh").read_text()
    if 'homekhelper_health_json_is_ok "$health"' not in recovery_helper:
        raise RuntimeError("recovery must parse the complete daemon health JSON before clearing its journal")
    if not installer.index('cp -a -- "$target" "$rollback_staging_directory/$key"') < installer.index(
        "transaction_started=true"
    ):
        raise RuntimeError("installer must capture existing targets before beginning replacement")
    if not installer.index('mv -f -- "$manifest_temporary" "$rollback_staging_directory/manifest"') < installer.index(
        'mv -T -- "$rollback_staging_directory" "$rollback_directory"'
    ) < installer.index("transaction_started=true"):
        raise RuntimeError("installer must atomically publish a complete recovery journal before replacing targets")
    mutation_start = installer.index("transaction_started=true")
    if not mutation_start < installer.index(
        'install_atomically "$recovery_helper" "$recovery_target" 0755', mutation_start
    ) < installer.index('for binary in "${managed_binaries[@]}"', mutation_start):
        raise RuntimeError("recovery helper must be installed before other package payloads")
    if 'trap \'finish_install "$?"\' EXIT' not in installer:
        raise RuntimeError("installer must route explicit exit failures through the rollback handler")
    rollback_start = installer.index("finish_install() {")
    rollback_end = installer.index("\ninstall_atomically() {", rollback_start)
    rollback = installer[rollback_start:rollback_end]
    if 'stop_transaction_units "${state_units[@]}"' not in rollback:
        raise RuntimeError("rollback must stop only units captured for this install transaction")
    if 'for unit in "${state_units[@]}"; do' not in rollback:
        raise RuntimeError("rollback must restore active state only for captured units")
    stop_start = installer.index("stop_transaction_units() {")
    stop_end = installer.index("\nfinish_install() {", stop_start)
    stop_helper = installer[stop_start:stop_end]
    if "unit=${units[$index]}" not in stop_helper or "${#units[@]} - 1" not in stop_helper:
        raise RuntimeError("rollback stop helper must traverse only its explicitly captured unit list")
    if "homekhelper-wasm-component-worker.socket" in stop_helper:
        raise RuntimeError("legacy package rollback must not stop an uncaptured component worker")
    forbidden = ("rm -rf /", "rm -rf -- /", "mkfs", "parted", "fdisk", "curl |", "wget |")
    for unsafe in forbidden:
        if unsafe in installer:
            raise RuntimeError(f"Debian installer must not contain destructive command: {unsafe}")


def check_fedora_selinux_and_runtime_preflight() -> None:
    """Keep Linux SELinux preflight fail-closed and free of guessed grants."""
    installer = (ROOT / "packaging/install-debian.sh").read_text()
    runtime_check = "openssl3_runtime_found=false"
    first_system_mutation = 'install --directory --owner root --group root --mode 0755 "$generation_directory"'
    if runtime_check not in installer:
        raise RuntimeError("Fedora installer must check the OpenSSL 3 runtime ABI")
    if installer.index(runtime_check) > installer.index(first_system_mutation):
        raise RuntimeError("Fedora OpenSSL runtime check must precede system changes")
    for required in (
        "if command -v selinuxenabled >/dev/null 2>&1; then",
        "elif [[ -r /sys/fs/selinux/enforce",
        "command -v getenforce",
        "$(getenforce) != Enforcing",
        "SELinux enforcing mode needs a reviewed HomeKhelper policy, which is not shipped in this release",
    ):
        if required not in installer:
            raise RuntimeError(f"Fedora enforcing-mode guard is missing: {required}")
    for forbidden in ("setenforce 0", "setenforce Permissive", "audit2allow", "semanage permissive"):
        if forbidden in installer:
            raise RuntimeError(f"Fedora installer must not weaken SELinux or infer grants: {forbidden}")


def check_privileged_state_boundary() -> None:
    """Keep privileged durable state outside the daemon's writable systemd paths."""
    daemon_unit = (ROOT / "packaging/systemd/homekhelperd.service").read_text()
    privileged_paths = [
        line.strip()
        for line in daemon_unit.splitlines()
        if not line.lstrip().startswith("#") and "/var/lib/homekhelper-privileged" in line
    ]
    if privileged_paths != ["ReadWritePaths=/var/lib/homekhelper-privileged/containers"]:
        raise RuntimeError(
            "daemon unit may access only the managed-container staging root within privileged state"
        )
    helper = read_rust_tree("crates/homekhelper-privileged/src")
    for expected in (
        'const PRIVILEGED_STATE_DIRECTORY: &str = "/var/lib/homekhelper-privileged"',
        '"/var/lib/homekhelper-privileged/wireguard-interfaces"',
        '"/var/lib/homekhelper-privileged/containers"',
        '"/var/lib/homekhelper-privileged/external-firewall.json"',
        "libc::O_NOFOLLOW | libc::O_CLOEXEC",
        "mode() & 0o777 != 0o600",
        "legacy-imports-complete-v1",
        "migrate_legacy_privileged_state_at(",
    ):
        if expected not in helper:
            raise RuntimeError(f"privileged helper is missing state boundary invariant: {expected}")
    recovery = (ROOT / "packaging/recover-debian-install.sh").read_text()
    for expected in (
        "container-root-migration-v1.pending",
        "homekhelper-container-root-migration-v1",
        "legacy_container=$(rooted_path var/lib/homekhelper/privileged-containers)",
        "new_container=$(rooted_path var/lib/homekhelper-privileged/containers)",
        "homekhelper-installer-recovery-v1",
        "homekhelper-installer-recovery-v2",
        "etc/systemd/system/homekhelper-luks-boot@.service",
        "homekhelper-luks-boot@*.service",
    ):
        if expected not in recovery:
            raise RuntimeError(f"installer recovery is missing container-state migration: {expected}")
    firewall_docs = (ROOT / "docs/plugins/external-firewall.md").read_text()
    if "/var/lib/homekhelper-privileged/external-firewall.json" not in firewall_docs:
        raise RuntimeError("external firewall docs do not use the protected state path")
    for script in (
        "tools/external_firewall_vm_e2e.sh",
        "tools/docker_vm_e2e.sh",
        "tools/podman_vm_e2e.sh",
        "tools/container_btrfs_vm_e2e.sh",
        "tools/container_ui_vm_e2e.sh",
    ):
        if "/var/lib/homekhelper/privileged-containers" in (ROOT / script).read_text():
            raise RuntimeError(f"VM fixture still expects the legacy container root: {script}")


def check_daemon_storage_mountpoint() -> None:
    """Keep the daemon's systemd writable path present before namespace setup."""
    unit = (ROOT / "packaging/systemd/homekhelperd.service").read_text()
    installer = (ROOT / "packaging/install-debian.sh").read_text()
    expected_path = "/mnt/homekhelper/storage"
    if f"ReadWritePaths={expected_path}" not in unit:
        raise RuntimeError("daemon unit storage path changed without matching installer coverage")
    required = (
        f"readonly storage_mount_directory='{expected_path}'",
        '[[ ! -L $directory ]] || fail "storage mount path must not contain symbolic links:',
        '[[ ! -e $directory || -d $directory ]] || fail "storage mount path component is not a directory:',
        "ensure_root_mount_parent /mnt",
        "ensure_root_mount_parent /mnt/homekhelper",
        'install --directory --owner root --group "$service_group" --mode 0750',
        '"$storage_mount_directory"',
        'if ! findmnt --noheadings --mountpoint "$storage_mount_directory"',
        "unmounted storage path must be root-owned",
        "unmounted storage path must not be group/world writable",
    )
    for expected in required:
        if expected not in installer:
            raise RuntimeError(f"Debian installer does not safely prepare the daemon storage path: {expected}")
    preparation = installer.index("ensure_root_mount_parent /mnt\n")
    service_install = installer.index('install_atomically "$template_directory/systemd/$unit"')
    service_start = installer.index("systemctl restart homekhelperd.service")
    if not preparation < service_install < service_start:
        raise RuntimeError("daemon storage mountpoint must exist before units are installed or started")


def check_removable_backup_hotplug_listener() -> None:
    """Allow the unprivileged daemon to receive bounded kernel hotplug refresh hints."""
    unit = (ROOT / "packaging/systemd/homekhelperd.service").read_text()
    address_family_directives = [
        line.strip()
        for line in unit.splitlines()
        if line.strip().startswith("RestrictAddressFamilies=")
    ]
    if address_family_directives != [
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK"
    ]:
        raise RuntimeError("daemon unit must allow the removable-media uevent listener")
    if "CapabilityBoundingSet=" not in unit or "NoNewPrivileges=yes" not in unit:
        raise RuntimeError("hotplug notifications must retain the daemon's unprivileged boundary")
    module = (ROOT / "modules/backup-removable/src/lib.rs").read_text()
    for expected in (
        "libc::NETLINK_KOBJECT_UEVENT",
        "MAX_UEVENT_BYTES",
        "MAX_UEVENTS_PER_BATCH",
        '"backup.removable.media.changed"',
        '"state":"changed"',
    ):
        if expected not in module:
            raise RuntimeError(f"removable backup hotplug listener is missing {expected}")


def check_storage_mount_propagation() -> None:
    """Require host storage mounts to propagate into the daemon's one-way slave namespace."""
    daemon = (ROOT / "packaging/systemd/homekhelperd.service").read_text()
    mount = (ROOT / "packaging/systemd/mnt-homekhelper-storage.mount").read_text()
    installer = (ROOT / "packaging/install-debian.sh").read_text()
    recovery = (ROOT / "packaging/recover-debian-install.sh").read_text()
    required_daemon = (
        "Requires=mnt-homekhelper-storage.mount",
        "After=network-online.target homekhelper-installer-recovery.service homekhelper-privileged.service mnt-homekhelper-storage.mount",
        "MountFlags=slave",
    )
    for expected in required_daemon:
        if expected not in daemon:
            raise RuntimeError(f"daemon must depend on the shared storage root and remain slave: {expected}")
    required_mount = (
        "What=/mnt/homekhelper/storage",
        "Where=/mnt/homekhelper/storage",
        "Type=none",
        "Options=bind,rshared",
    )
    for expected in required_mount:
        if expected not in mount:
            raise RuntimeError(f"storage propagation mount must set {expected}")
    if "mnt-homekhelper-storage.mount" not in installer:
        raise RuntimeError("Debian installer must manage and verify the storage propagation mount")
    if "etc/systemd/system/mnt-homekhelper-storage.mount" not in recovery:
        raise RuntimeError("installer recovery must recognize the storage propagation mount unit")


def check_luks_boot_unlock_packaging() -> None:
    """Install the per-volume TPM unit without enrolling or enabling any volume."""
    unit = (ROOT / "packaging/systemd/homekhelper-luks-boot@.service").read_text()
    installer = (ROOT / "packaging/install-debian.sh").read_text()
    recovery = (ROOT / "packaging/recover-debian-install.sh").read_text()
    verifier = (ROOT / "packaging/verify-release.sh").read_text()
    for expected in (
        "LoadCredentialEncrypted=homekhelper-luks-%i:/var/lib/homekhelper-privileged/luks-boot/credentials/%i.cred",
        "ExecStart=/usr/bin/homekhelper-privileged luks-boot-unlock %i",
        "ProtectSystem=strict",
        "ReadWritePaths=/etc/homekhelper",
        "ReadWritePaths=/var/lib/homekhelper-privileged/luks-boot",
        "ReadWritePaths=/mnt/homekhelper/storage/%i",
        "Before=homekhelper-privileged.service homekhelperd.service",
        "ConditionPathExists=/var/lib/homekhelper-privileged/luks-boot/registry.json",
    ):
        if expected not in unit:
            raise RuntimeError(f"LUKS boot unit is missing its restricted credential lifecycle: {expected}")
    if "homekhelper-luks-boot@.service" not in installer:
        raise RuntimeError("Debian installer must manage and verify the optional LUKS boot unit")
    if "homekhelper-installer-recovery-v2" not in installer:
        raise RuntimeError("installer recovery journal must include the LUKS boot template")
    if "homekhelper-luks-boot@*.service" not in installer or "homekhelper-luks-boot@*.service" not in recovery:
        raise RuntimeError("installer rollback must snapshot only validated enrolled LUKS unit instances")
    if "etc/systemd/system/homekhelper-luks-boot@.service" not in recovery:
        raise RuntimeError("installer recovery must allowlist and require the LUKS boot template")
    if "TPM-backed LUKS boot unlock unit is missing from the release package" not in verifier:
        raise RuntimeError("Debian release package must require the LUKS boot unit template")
    enable_services = installer.split("if [[ $enable_services == true ]]; then", 1)[-1]
    if "enable homekhelper-luks-boot@" in enable_services:
        raise RuntimeError("ordinary installation must not enroll or enable a LUKS volume")


def check_daemon_unit_in_isolated_root() -> None:
    """Parse the service against a temporary root with minimal system-target fixtures."""
    analyzer = shutil.which("systemd-analyze")
    if analyzer is None:
        return
    unit = ROOT / "packaging/systemd/homekhelperd.service"
    with tempfile.TemporaryDirectory(prefix="homekhelper-systemd-root-") as directory:
        root = Path(directory)
        unit_path = root / "etc/systemd/system/homekhelperd.service"
        privileged_unit_path = root / "etc/systemd/system/homekhelper-privileged.service"
        recovery_unit_path = root / "etc/systemd/system/homekhelper-installer-recovery.service"
        buildd_unit_path = root / "etc/systemd/system/homekhelper-buildd@.service"
        luks_unit_path = root / "etc/systemd/system/homekhelper-luks-boot@.service"
        mount_unit_path = root / "etc/systemd/system/mnt-homekhelper-storage.mount"
        resolver = root / "usr/bin/homekhelper-generation-resolver"
        helper = root / "usr/bin/homekhelper-privileged"
        install = root / "usr/bin/install"
        buildd = root / "usr/bin/homekhelper-buildd"
        corec = root / "usr/bin/corec"
        recovery_helper = root / "usr/lib/homekhelper/recover-debian-install.sh"
        mountpoint = root / "mnt/homekhelper/storage"
        unit_path.parent.mkdir(parents=True)
        system_units = root / "usr/lib/systemd/system"
        system_units.mkdir(parents=True)
        # Recent systemd-analyze versions build a start graph while verifying units below --root.
        # Keep that graph hermetic by providing only dependency target stubs; the check validates
        # our packaged units' syntax and references, not the host's boot graph.
        for target in (
            "basic.target",
            "local-fs.target",
            "multi-user.target",
            "network-online.target",
            "network.target",
            "shutdown.target",
            "sysinit.target",
            "systemd-cryptsetup.target",
        ):
            (system_units / target).write_text(
                f"[Unit]\nDescription=Isolated verification fixture for {target}\n",
                encoding="utf-8",
            )
        resolver.parent.mkdir(parents=True)
        mountpoint.mkdir(parents=True)
        (mountpoint / "archive").mkdir()
        (root / "var/lib/homekhelper").mkdir(parents=True)
        (root / "var/lib/homekhelper-privileged/luks-boot/credentials").mkdir(parents=True)
        shutil.copy2(unit, unit_path)
        shutil.copy2(ROOT / "packaging/systemd/homekhelper-privileged.service", privileged_unit_path)
        shutil.copy2(
            ROOT / "packaging/systemd/homekhelper-installer-recovery.service",
            recovery_unit_path,
        )
        shutil.copy2(ROOT / "packaging/systemd/homekhelper-buildd@.service", buildd_unit_path)
        shutil.copy2(ROOT / "packaging/systemd/homekhelper-luks-boot@.service", luks_unit_path)
        shutil.copy2(ROOT / "packaging/systemd/mnt-homekhelper-storage.mount", mount_unit_path)
        resolver.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        install.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        buildd.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        corec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        recovery_helper.parent.mkdir(parents=True)
        recovery_helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        resolver.chmod(0o755)
        helper.chmod(0o755)
        install.chmod(0o755)
        buildd.chmod(0o755)
        corec.chmod(0o755)
        recovery_helper.chmod(0o755)
        result = subprocess.run(
            [
                analyzer,
                f"--root={root}",
                "verify",
                "/etc/systemd/system/homekhelperd.service",
                "/etc/systemd/system/homekhelper-privileged.service",
                "/etc/systemd/system/homekhelper-installer-recovery.service",
                "/etc/systemd/system/homekhelper-buildd@.service",
                "/etc/systemd/system/homekhelper-luks-boot@.service",
                "/etc/systemd/system/mnt-homekhelper-storage.mount",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode:
            raise RuntimeError(
                "daemon unit failed systemd-analyze in an isolated root fixture: "
                f"{result.stderr.strip()}"
            )


def check_release_trust_root() -> None:
    """Require GitHub Releases HTTPS digests and reject a separate signature authority."""
    fetcher = (ROOT / "packaging/github-release-download.py").read_text()
    for expected in (
        'REPOSITORY = "DrapNard/HomeKhelper"',
        "api.github.com/repos/{REPOSITORY}",
        'digest = asset.get("digest")',
        'digest.startswith("sha256:")',
        "browser_download_url",
        "MAX_ARCHIVE_BYTES",
        "os.replace(temporary, destination)",
    ):
        if expected not in fetcher:
            raise RuntimeError(f"GitHub release digest validation is missing: {expected}")
    if "tools/release_attest.sh" in (ROOT / "tools/release_package.sh").read_text():
        raise RuntimeError("release package must not ship a detached-signature authority")
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    if "actions/attest" in workflow or "attestations: write" in workflow:
        raise RuntimeError("release workflow must not create GitHub artifact attestations")
    if not (ROOT / "tools/github_release_download_test.py").is_file():
        raise RuntimeError("mocked GitHub release digest tests are missing")

def check_verified_debian_release_path() -> None:
    """Require a fixed GitHub source, HTTPS digest check, and confined archive extraction."""
    wrapper = (ROOT / "packaging/install-verified-debian.sh").read_text()
    online_installer = (ROOT / "packaging/install-from-url.sh").read_text()
    verifier = (ROOT / "packaging/verify-release.sh").read_text()
    bootstrap = (ROOT / "packaging/bootstrap-linux.sh").read_text()
    for expected in (
        "--archive RELEASE.tar --expected-sha256 SHA256",
        "homekhelper_validate_release_inputs",
        "homekhelper_copy_release_inputs",
        '"$expected_sha256"',
        'fedora) installer="$package_root/packaging/install-fedora.sh" ;;',
    ):
        if expected not in wrapper:
            raise RuntimeError(f"verified installer wrapper is missing: {expected}")
    for expected in (
        "--version VERSION",
        'release_fetcher="$script_directory/github-release-download.py"',
        'install_arguments=(--archive "$archive" --expected-sha256 "$expected_sha256")',
        '"$verified_installer" "${install_arguments[@]}"',
    ):
        if expected not in online_installer:
            raise RuntimeError(f"GitHub online installer is missing: {expected}")
    for expected in (
        "--version VERSION",
        "--mode binary|source",
        'online_installer="$script_directory/install-from-url.sh"',
        'readonly raw_root="https://raw.githubusercontent.com/DrapNard/HomeKhelper/v$version/packaging"',
        'support_files=(install-from-url.sh install-verified-debian.sh github-release-download.py verify-release.sh release-inputs.sh)',
        'install_arguments=(--version "$version")',
        'source "$package_manager_helper"',
    ):
        if expected not in bootstrap:
            raise RuntimeError(f"Debian bootstrap is missing: {expected}")
    release_workflow = (ROOT / ".github/workflows/release-linux.yml").read_text()
    for expected in (
        'tags:\n      - "v*"',
        "ubuntu-24.04-arm",
        "tools/release_package.sh",
        "packaging/verify-release.sh",
        'cmp --silent "$payload_manifest" "$package_root/CORE-PAYLOADS.json"',
        'git fetch --force --no-tags origin',
        'sha256sum --check --strict "$(basename "$payload_checksum")"',
        "gh release create",
        "gh release upload",
        "gh release edit",
    ):
        if expected not in release_workflow:
            raise RuntimeError(f"Linux GitHub release workflow is incomplete: {expected}")
    publish_job = release_workflow.split("  publish-release:", 1)[1]
    if publish_job.index("actions/checkout@") > publish_job.index("actions/download-artifact@"):
        raise RuntimeError("release publishing must check out the repository before verifying its tag")
    sidecar_check = release_workflow.index(
        'cmp --silent "$payload_manifest" "$package_root/CORE-PAYLOADS.json"'
    )
    artifact_upload = release_workflow.index("actions/upload-artifact@")
    publish_digest_check = release_workflow.index(
        'sha256sum --check --strict "$(basename "$payload_checksum")"'
    )
    release_creation = release_workflow.index("gh release create")
    if not sidecar_check < artifact_upload or not publish_digest_check < release_creation:
        raise RuntimeError("release manifest and digests must validate before artifact/release publication")
    if 'sha256sum -- "$(basename "$payload_manifest")"' not in release_workflow:
        raise RuntimeError("release workflow must emit the core manifest checksum beside the archive")
    digest_position = verifier.index('[[ $actual_sha256 == "$expected_sha256" ]]')
    list_position = verifier.index("tar --list --file")
    extract_position = verifier.index("tar --extract --file")
    if not digest_position < list_position < extract_position:
        raise RuntimeError("release archive SHA-256 must be checked before listing or extraction")
    for expected in (
        "archive contains an invalid path character",
        "archive may contain only regular files and directories",
        "archive contains duplicate members",
        "release target $release_target does not match this Linux host",
        "component worker binary requires both its service and socket units",
        'sha256sum --check --strict ARTIFACTS.sha256',
    ):
        if expected not in verifier:
            raise RuntimeError(f"verified release extraction is missing: {expected}")
    input_validator = (ROOT / "packaging/release-inputs.sh").read_text()
    for expected in (
        "4294967296",
        "! -L $path",
        "os.O_NOFOLLOW | os.O_NONBLOCK",
        "os.fstat(source_fd)",
        "limit + 1 - copied",
        "os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW",
    ):
        if expected not in input_validator:
            raise RuntimeError(f"verified release input bounds are missing: {expected}")
    release_readiness = (ROOT / "docs/operations/release-readiness.md").read_text()
    if "GitHub Release API" not in release_readiness:
        raise RuntimeError("release readiness docs must describe the GitHub digest trust flow")
    vm_test = (ROOT / "tools/verified_install_vm_e2e.sh").read_text()
    for expected in (
        "--expected-sha256",
        "release archive SHA-256 does not match expected digest",
        "rollback restored the previous files and service state",
    ):
        if expected not in vm_test:
            raise RuntimeError(f"Debian installer VM test is missing: {expected}")

def check_launchd() -> None:
    with (ROOT / "packaging/launchd/org.homekhelper.daemon.plist").open("rb") as source:
        service = plistlib.load(source)
    if service.get("UserName") != "homekhelper":
        raise RuntimeError("launchd daemon must run as the homekhelper account")
    if service.get("Umask") != 0o077:
        raise RuntimeError("launchd daemon must use an owner-private umask")
    if service.get("RunAtLoad") is not True:
        raise RuntimeError("launchd daemon must start on load")
    arguments = service.get("ProgramArguments")
    if arguments != ["/Library/Application Support/HomeKhelper/current-daemon"]:
        raise RuntimeError("launchd daemon must execute only the root-resolved generation link")
    environment = service.get("EnvironmentVariables")
    if not isinstance(environment, dict) or environment.get("HOMEKHELPER_STATE_PATH") != (
        "/Library/Application Support/HomeKhelper/state/homekhelper.db"
    ):
        raise RuntimeError("launchd daemon must use its dedicated state path")
    if environment.get("HOME") != "/Library/Application Support/HomeKhelper/state":
        raise RuntimeError("launchd daemon must use its dedicated private HOME")
    if environment.get("HOMEKHELPER_SECRET_BACKEND") != "encrypted-vault":
        raise RuntimeError("headless launchd service must explicitly select its encrypted vault")
    if environment.get("HOMEKHELPER_GENERATION_ROOT") != (
        "/Library/Application Support/HomeKhelper/generations"
    ):
        raise RuntimeError("launchd daemon must use the managed immutable generation root")
    if "HOMEKHELPER_DEV_BOOTSTRAP_AUTH" in environment:
        raise RuntimeError("launchd unit must not enable development bootstrap authentication")
    with (ROOT / "packaging/launchd/org.homekhelper.generation-resolver.plist").open(
        "rb"
    ) as source:
        resolver = plistlib.load(source)
    if resolver.get("Label") != "org.homekhelper.generation-resolver":
        raise RuntimeError("launchd resolver label is unexpected")
    if resolver.get("UserName") is not None:
        raise RuntimeError("launchd resolver must retain its root-only system authority")
    if resolver.get("RunAtLoad") is not False or resolver.get("KeepAlive") is not False:
        raise RuntimeError("launchd resolver must be an explicit one-shot service")
    if resolver.get("ProgramArguments") != [
        "/usr/local/libexec/homekhelper-generation-resolver",
        "--generation-root",
        "/Library/Application Support/HomeKhelper/generations",
        "--runtime-link",
        "/Library/Application Support/HomeKhelper/current-daemon",
        "--fallback-daemon",
        "/usr/local/libexec/homekhelperd",
    ]:
        raise RuntimeError("launchd resolver arguments must be fixed and reviewed")
    with (ROOT / "packaging/launchd/org.homekhelper.privileged.plist").open("rb") as source:
        helper = plistlib.load(source)
    if helper.get("UserName") is not None or helper.get("ProgramArguments") != [
        "/usr/local/libexec/homekhelper-privileged", "serve", "--socket",
        "/var/run/homekhelper/privileged.sock", "--allowed-user", "homekhelper",
    ]:
        raise RuntimeError("launchd helper must use its fixed root service/socket arguments")
    if environment.get("HOMEKHELPER_PRIVILEGED_SOCKET") != "/var/run/homekhelper/privileged.sock":
        raise RuntimeError("launchd daemon/helper socket paths must agree")


def check_macos_installer() -> None:
    installer = (ROOT / "packaging/install-macos.sh").read_text()
    for expected in (
        "set -euo pipefail", "check_directory", "8#$mode & 0022",
        "legacy state detected", "existing service account and group IDs do not match",
        "no unused service identity ID", "launchctl bootout", "launchctl bootstrap",
        'readonly state_directory="$managed_directory/state"',
        'install -d -o root -g wheel -m 0755 "$binary_directory" "$managed_directory" "$generation_directory"',
        'install -d -o "$service_user" -g "$service_group" -m 0700 "$state_directory"',
        "/usr/bin/plutil -lint", "homekhelper-generation-resolver",
    ):
        if expected not in installer:
            raise RuntimeError(f"macOS installer missing invariant: {expected}")
    for forbidden in ("rm -rf", "diskutil erase", "diskutil delete", "chown -R"):
        if forbidden in installer:
            raise RuntimeError(f"macOS installer contains unsafe command: {forbidden}")


def check_shell_syntax() -> None:
    """Keep checked-in operational scripts parseable before they reach a host."""
    scripts = sorted((ROOT / "packaging").glob("*.sh")) + sorted(
        (ROOT / "tools").glob("*.sh")
    )
    if not scripts:
        raise RuntimeError("expected checked-in operational shell scripts")
    for script in scripts:
        result = subprocess.run(
            ["bash", "-n", str(script)], capture_output=True, text=True, check=False
        )
        if result.returncode:
            raise RuntimeError(
                f"shell syntax validation failed for {script.relative_to(ROOT)}: "
                f"{result.stderr.strip()}"
            )


def main() -> None:
    check_systemd()
    check_component_worker_systemd()
    check_optional_builder_deployment()
    check_privileged_systemd()
    check_webdav_systemd()
    check_debian_installer()
    check_fedora_selinux_and_runtime_preflight()
    check_privileged_state_boundary()
    check_daemon_storage_mountpoint()
    check_removable_backup_hotplug_listener()
    check_storage_mount_propagation()
    check_luks_boot_unlock_packaging()
    check_daemon_unit_in_isolated_root()
    check_release_trust_root()
    check_verified_debian_release_path()
    check_launchd()
    check_macos_installer()
    check_shell_syntax()
    print("packaging templates passed security checks")


if __name__ == "__main__":
    main()
