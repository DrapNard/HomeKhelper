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


def check_optional_builder_deployment() -> None:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    parser.read(ROOT / "packaging/systemd/homekhelper-builder.service")
    builder = parser["Service"]
    expected = {
        "User": "homekhelper-builder",
        "Group": "homekhelper-builder",
        "UMask": "0077",
        "NoNewPrivileges": "yes",
        "CapabilityBoundingSet": "",
        "AmbientCapabilities": "",
        "PrivateTmp": "yes",
        "PrivateDevices": "yes",
        "ProtectSystem": "strict",
        "ProtectHome": "yes",
        "ProtectKernelLogs": "yes",
        "ProtectKernelModules": "yes",
        "ProtectKernelTunables": "yes",
        "ProtectControlGroups": "yes",
        "ProtectClock": "yes",
        "ProtectHostname": "yes",
        "ProtectProc": "invisible",
        "RestrictSUIDSGID": "yes",
        "RestrictNamespaces": "yes",
        "RestrictRealtime": "yes",
        "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
        "SystemCallArchitectures": "native",
        "LockPersonality": "yes",
        "SystemCallFilter": "~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap",
        "StateDirectory": "homekhelper-builder",
        "StateDirectoryMode": "0700",
        "CacheDirectory": "homekhelper-builder/bases",
        "CacheDirectoryMode": "0700",
        "ReadWritePaths": "/var/lib/homekhelper-builder /var/cache/homekhelper-builder",
        "MemoryDenyWriteExecute": "yes",
        "CPUQuota": "100%",
        "MemoryMax": "4G",
        "TasksMax": "64",
        "ExecStart": "/usr/bin/corec builder-serve",
    }
    for key, value in expected.items():
        if builder.get(key) != value:
            raise RuntimeError(f"remote builder service must set {key}={value}")
    if "--bind" in builder.get("ExecStart", ""):
        raise RuntimeError("builder service must not override its loopback-only default bind")
    builder_unit = (ROOT / "packaging/systemd/homekhelper-builder.service").read_text()
    for expected in (
        "Environment=HOMEKHELPER_BUILDER_BASE_CACHE=/var/cache/homekhelper-builder/bases",
        "Environment=HOMEKHELPER_BUILDER_STATE_DIRECTORY=/var/lib/homekhelper-builder",
        "Environment=HOMEKHELPER_BUILDER_AUTH_TOKEN_FILE=/etc/homekhelper-builder/auth.token",
        "Environment=HOMEKHELPER_BUILDER_GENERATION_SIGNING_KEY=%d/homekhelper-builder-generation.key",
        "Environment=HOMEKHELPER_BUILDER_RESPONSE_SIGNING_KEY=%d/homekhelper-builder-response.key",
        "LoadCredentialEncrypted=homekhelper-builder-generation.key",
        "LoadCredentialEncrypted=homekhelper-builder-response.key",
        "EnvironmentFile=-/etc/homekhelper-builder/builder.env",
    ):
        if expected not in builder_unit:
            raise RuntimeError(f"remote builder service path is missing: {expected}")

    # Parse the shipped unit with systemd's own verifier in an isolated temporary root. A tiny
    # executable placeholder satisfies systemd's ExecStart path check; the fixture never runs it.
    # This catches syntax/deprecation problems that configparser cannot detect, without requiring
    # root, changing the host service manager, or installing the project binary into /usr/bin.
    systemd_analyze = shutil.which("systemd-analyze")
    if systemd_analyze:
        with tempfile.TemporaryDirectory(prefix="homekhelper-builder-unit-") as temporary:
            isolated_root = Path(temporary)
            unit_directory = isolated_root / "etc/systemd/system"
            unit_directory.mkdir(parents=True)
            (unit_directory / "homekhelper-builder.service").write_text(builder_unit)
            shutil.copy2(
                ROOT / "packaging/systemd/homekhelper-installer-recovery.service",
                unit_directory / "homekhelper-installer-recovery.service",
            )

            executable = isolated_root / "usr/bin/corec"
            executable.parent.mkdir(parents=True)
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(0o755)

            target = isolated_root / "usr/lib/systemd/system/network-online.target"
            target.parent.mkdir(parents=True)
            target.write_text("[Unit]\nDescription=Fixture network online target\n")
            for target_name in ("local-fs.target", "multi-user.target"):
                (target.parent / target_name).write_text(
                    f"[Unit]\nDescription=Fixture {target_name}\n"
                )
            recovery_helper = isolated_root / "usr/lib/homekhelper/recover-debian-install.sh"
            recovery_helper.parent.mkdir(parents=True)
            recovery_helper.write_text("#!/bin/sh\nexit 0\n")
            recovery_helper.chmod(0o755)

            result = subprocess.run(
                [
                    systemd_analyze,
                    f"--root={isolated_root}",
                    "verify",
                    "homekhelper-builder.service",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            if result.returncode:
                raise RuntimeError(
                    "systemd rejected the optional builder unit: "
                    + (result.stderr.strip() or result.stdout.strip())
                )

    installer = (ROOT / "packaging/install-debian.sh").read_text()
    for required in (
        "groupadd --system homekhelper-builder",
        "useradd --system --gid homekhelper-builder --home-dir /nonexistent",
        "--shell /usr/sbin/nologin homekhelper-builder",
        '"$unit_directory/homekhelper-builder.service"',
    ):
        if required not in installer:
            raise RuntimeError(f"Linux installer does not provision the builder identity/unit: {required}")

    daemon = configparser.ConfigParser(interpolation=None, strict=False)
    daemon.optionxform = str
    daemon.read(ROOT / "packaging/systemd/homekhelperd.service")
    environment_files = daemon["Service"].get("EnvironmentFile", "").splitlines()
    if "-/etc/homekhelper/builder-client.env" not in environment_files:
        raise RuntimeError("remote builder client configuration must be optional and absent by default")

    if "systemctl enable homekhelper-builder.service" in installer or "enable --now homekhelper-builder.service" in installer:
        raise RuntimeError("default installation must leave the optional builder disabled")
    setup = (ROOT / "packaging/homekhelper-builder-setup.sh").read_text()
    for required in (
        "corec builder-keygen", "corec builder-public-key", "corec builder-import-base",
        'bootstrap_public_key="$builder_directory/.bootstrap-generation.pub"',
        '--trusted-public-key "$bootstrap_public_key"',
        "ensure_builder_host_credential_key", "systemd-creds encrypt --with-key=host",
        "generation.cred", "response.cred",
        "host credential key must be root-owned and private",
        "systemctl enable --now homekhelper-builder.service",
        "HOMEKHELPER_PLUGIN_BUILDER_URL", "HTTPS_URL",
        "trap builder_setup_cleanup EXIT",
        "builder_setup_complete=0",
        "builder_service_activation_attempted=1",
        "builder_setup_complete=1",
        "systemctl disable --now homekhelper-builder.service",
        "builder_state_directory_initially_absent=1",
        "builder state directory already exists; preserve it",
        "rm -rf -- \"$builder_state_directory\"",
        "remove_imported_builder_base_while_locked()",
        "fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)",
        "builder base cache is busy; preserving the imported generation",
        "preserving imported base %s because its cache lock could not be acquired safely",
        "retaining the persistent import lock and its cache directory for safe future imports",
        "os.open(lock_path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)",
        "shutil.rmtree(target)",
        "os.fsync(directory_fd)",
        "--registry-ca-certificate",
        "HOMEKHELPER_BUILDER_REGISTRY_CA_CERTIFICATE",
        "root-owned and not group/world-writable",
        "--mode 0640",
        "require_private_file \"$1\"",
        "setup_stage=$(mktemp -d /etc/homekhelper/.builder-client-setup.XXXXXXXX)",
        "client_setup_cleanup()",
        "client_setup_restart_attempted=1",
        "Builder client setup failed; the daemon was restarted with builder access disabled.",
        "Builder client setup staging data remains at",
        "client-remove)",
        "builder client configuration has an unexpected format",
        "builder-client.env builder.token builder-response.pub builder-ca.pem",
        "client_remove_complete=0",
        "client_remove_cleanup()",
        "systemctl restart homekhelperd.service",
        "Builder client removal failed; the original configuration was restored.",
        "root-only credential backup remains at",
    ):
        if required not in setup:
            raise RuntimeError(f"explicit builder deployment flow is missing {required}")
    for required in (
        "server-enable)",
        "server-disable)",
        "validate_builder_server_configuration()",
        "migrate_legacy_builder_signing_credentials()",
        "systemd-creds encrypt --with-key=host --name=homekhelper-builder-generation.key",
        "HOMEKHELPER_BUILDER_GENERATION_SIGNING_KEY|HOMEKHELPER_BUILDER_RESPONSE_SIGNING_KEY",
        "systemd could not reload the builder credential unit",
        "builder service could not restart with encrypted credentials",
        "builder_service_health_check()",
        "Builder service: disabled and stopped; signing keys, state, and base cache were preserved.",
        "Builder service: active and healthy (loopback 127.0.0.1:9444).",
    ):
        if required not in setup:
            raise RuntimeError(f"optional builder service lifecycle is incomplete: {required}")
    server_enable_flow = setup.split("    server-enable)", 1)[1].split("    server-disable)", 1)[0]
    if server_enable_flow.index("migrate_legacy_builder_signing_credentials") > server_enable_flow.index(
        "systemctl enable --now homekhelper-builder.service"
    ):
        raise RuntimeError("legacy builder signing keys must migrate before systemd activation")
    if server_enable_flow.index("systemctl daemon-reload") > server_enable_flow.index(
        "systemctl enable --now homekhelper-builder.service"
    ):
        raise RuntimeError("builder activation must reload its credential unit first")
    if server_enable_flow.index("builder_service_health_check") > server_enable_flow.index(
        'rm -f -- /etc/homekhelper-builder/generation.key'
    ):
        raise RuntimeError("legacy plaintext builder keys must remain until encrypted startup is healthy")
    server_disable_flow = setup.split("    server-disable)", 1)[1].split("    server)", 1)[0]
    if "validate_builder_server_configuration" in server_disable_flow:
        raise RuntimeError("builder server-disable must still stop a service with damaged credentials")
    if "systemctl is-active --quiet homekhelper-builder.service" not in server_disable_flow or \
        "systemctl is-enabled --quiet homekhelper-builder.service" not in server_disable_flow:
        raise RuntimeError("builder server-disable must verify the service is stopped and disabled")
    builder_base_cleanup = setup.split("remove_imported_builder_base_while_locked()", 1)[1].split("\n}", 1)[0]
    if builder_base_cleanup.index("fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)") > builder_base_cleanup.index("shutil.rmtree(target)"):
        raise RuntimeError("builder rollback must acquire the stable cache lock before deleting its imported base")
    if 'rm -rf -- "/var/cache/homekhelper-builder/bases/$imported_base_id"' in setup:
        raise RuntimeError("builder rollback must not delete a base without owning the stable cache lock")
    if "rm -f -- \"$lock_path\"" in setup or "rm -f -- \"$lock_file\"" in setup:
        raise RuntimeError("builder rollback must preserve the persistent cache lock inode")
    if (
        "if systemctl is-active --quiet homekhelper-builder.service \\\n                        || systemctl is-enabled --quiet homekhelper-builder.service;"
        not in setup
    ):
        raise RuntimeError("builder setup rollback must preserve configuration for an active or enabled unit")
    if setup.index("imported_base_id=$base_id") < setup.index("corec builder-import-base"):
        raise RuntimeError("builder bootstrap must track the base only after a successful import")
    server_setup_flow = setup.split("    server)\n", 1)[1].split("    client)\n", 1)[0]
    if not (
        server_setup_flow.index('install --owner homekhelper-builder --group homekhelper-builder --mode 0400')
        < server_setup_flow.index('runuser --user homekhelper-builder -- /usr/bin/corec builder-import-base')
        < server_setup_flow.index('rm -f -- "$bootstrap_public_key"')
    ):
        raise RuntimeError("builder base import must use a temporary public key readable to its service account")
    if server_setup_flow.index("builder_service_activation_attempted=1") > server_setup_flow.index(
        "systemctl enable --now homekhelper-builder.service"
    ):
        raise RuntimeError("builder bootstrap must arm rollback before enabling the service")
    client_setup_flow = setup.split("    client)", 1)[1].split("    client-remove)", 1)[0]
    if client_setup_flow.index("client_setup_restart_attempted=1") > client_setup_flow.rindex("systemctl restart homekhelperd.service"):
        raise RuntimeError("builder client setup must arm rollback before restarting the daemon")
    if client_setup_flow.index("mv -- \"$setup_stage/builder-client.env\"") > client_setup_flow.rindex("systemctl restart homekhelperd.service"):
        raise RuntimeError("builder client setup must publish the complete config before restarting the daemon")
    setup_gate_path = ROOT / "tools/builder_setup_vm_e2e.sh"
    if not setup_gate_path.is_file():
        raise RuntimeError("optional builder guest bootstrap/rollback E2E is missing")
    setup_gate = setup_gate_path.read_text()
    for required in (
        "HOMEKHELPER_SIGNED_CANDIDATE_DIR",
        'packaging/homekhelper-builder-setup.sh',
        "installed-artifacts.sha256",
        'git -C "$project_root" archive --format=tar "$candidate_commit" web',
        'sha256sum --check --status',
        '(cd -- "$root" && /usr/bin/corec build',
        "[[ -f $root/web/index.html",
        "injected builder activation failure",
        "127.0.0.1:9444/healthz",
        "builder setup rollback",
        ".homekhelper-base-import.lock",
        "failed builder bootstrap retained an imported base alongside its persistent lock",
        "root:root:600",
        '"$setup" server-disable',
        '"$setup" server-enable',
        "builder server-enable accepted an unsafe signing-key mode",
        "injected failure after builder service partially activated",
        '"$root/partial-enable.log"',
        "builder server disable/re-enable preserves state and rejects unsafe credentials.",
    ):
        if required not in setup_gate:
            raise RuntimeError(f"optional builder VM gate is missing {required}")
    acceptance = (ROOT / "tools/linux_v0_acceptance.sh").read_text()
    if "make builder-setup-vm-e2e" not in acceptance or \
        'HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory"' not in acceptance:
        raise RuntimeError("Linux acceptance must run the optional builder gate on its signed candidate")
    compiler_docs = (ROOT / "docs/architecture/core-compiler.md").read_text()
    for required in (
        "## Optional remote-builder deployment",
        "packaging/homekhelper-builder-setup.sh server",
        "`homekhelper-builder`",
        "`127.0.0.1:9444`",
        "packaging/README.md#optional-remote-plugin-builder",
        "`make builder-setup-vm-e2e`",
        "None of these steps are run by the default installer.",
    ):
        if required not in compiler_docs:
            raise RuntimeError(f"core compiler documentation is missing {required}")
    proxy = (ROOT / "packaging/reverse-proxy/nginx/homekhelper-builder.conf").read_text()
    for required in (
        "listen 443 ssl",
        "allow 203.0.113.10/32",
        "deny all",
        "127.0.0.1:9444",
        "limit_req_zone $binary_remote_addr",
        "if ($request_method != POST)",
        "limit_conn_zone $binary_remote_addr",
        "limit_conn homekhelper_builder_conn 2",
        "limit_conn_status 429",
        "client_max_body_size 16k",
    ):
        if required not in proxy:
            raise RuntimeError(f"builder HTTPS example is missing {required}")
    client = (ROOT / "crates/homekhelper-daemon/src/plugin_builder.rs").read_text()
    for required in (
        'endpoint.scheme() != "https"',
        "reqwest::redirect::Policy::none()",
        "verify_build_response",
        "verify_removal_response",
    ):
        if required not in client:
            raise RuntimeError(f"remote builder client is missing transport/integrity enforcement: {required}")
    server = (ROOT / "tools/corec/src/builder_server.rs").read_text()
    if "fn validate_builder_bind(bind: SocketAddr) -> Result<()>" not in server \
        or "if !bind.ip().is_loopback()" not in server \
        or "validate_builder_bind(config.bind)?;" not in server \
        or "has_valid_bearer_token" not in server:
        raise RuntimeError("builder must enforce loopback binding and bearer authentication")
    for required in (
        '.route("/healthz", get(builder_health))',
        "fn builder_health_snapshot(",
        "cache_entries",
        "cache_entry_limit",
        "cached_response_bytes",
        "largest_response_headroom_bytes",
        "builder_cache_stats",
    ):
        if required not in server:
            raise RuntimeError(f"builder readiness and capacity diagnostics are missing {required}")
    builder_build_script = (ROOT / "tools/corec/build.rs").read_text()
    daemon_build_script_path = ROOT / "crates/homekhelper-daemon/build.rs"
    if not daemon_build_script_path.is_file():
        raise RuntimeError("daemon must embed the same checked source snapshot as corec")
    daemon_build_script = daemon_build_script_path.read_text()
    plugin_builder = (ROOT / "crates/homekhelper-daemon/src/plugin_builder.rs").read_text()
    for required in (
        "HOMEKHELPER_CARGO_LOCK_SHA256",
        "HOMEKHELPER_RUST_TOOLCHAIN_SHA256",
        "HOMEKHELPER_BUILDER_HOST",
        "HOMEKHELPER_BUILD_PROFILE",
    ):
        if required not in builder_build_script:
            raise RuntimeError(f"corec must attest its hermetic build input identity: {required}")
    for required in (
        "source_tree_snapshot(&workspace)",
        "cargo:rustc-env=HOMEKHELPER_SOURCE_DIGEST={source_digest}",
    ):
        if required not in daemon_build_script:
            raise RuntimeError(f"daemon must pin the same source snapshot: {required}")
    for required in (
        "attestation.format_version != 2",
        'env!("HOMEKHELPER_SOURCE_DIGEST")',
        'include_bytes!("../../../Cargo.lock")',
        '"../../../rust-toolchain.toml"',
        "corec_sha256",
    ):
        if required not in plugin_builder:
            raise RuntimeError(f"daemon builder verification omits an input identity: {required}")
    if "const INSTALL_PROTOCOL_VERSION: u32 = 3;" not in server or \
        "const REMOVE_PROTOCOL_VERSION: u32 = 4;" not in server:
        raise RuntimeError("builder input attestation changes must use the versioned v3/v4 protocol")
    if "location / {\n        return 404;" not in proxy:
        raise RuntimeError("builder health diagnostics must remain local-only in the HTTPS example")
    corec = (ROOT / "tools/corec/src/main.rs").read_text()
    corec_builder = (ROOT / "tools/corec/src/builder_server.rs").read_text()
    if 'default_value = "127.0.0.1:9444"' not in corec:
        raise RuntimeError("remote builder default bind must remain loopback-only")
    if (
        "fn load_registry_ca_certificate(" not in corec
        or "private registry CA certificate must be root-owned" not in corec
        or "super::load_registry_ca_certificate(path)?;" not in corec_builder
    ):
        raise RuntimeError("builder-service registry CA must remain root-owned and validated")
    if (
        "fn load_local_registry_ca_certificate(" not in corec
        or "registry CA certificate must be a bounded regular PEM file" not in corec
        or "add_root_certificate(load_local_registry_ca_certificate(path)?)" not in corec
    ):
        raise RuntimeError("CLI registry CA must be bounded and additive to default TLS roots")
    builder_install_gate = ROOT / "tools/builder_service_install_fixture.py"
    if not builder_install_gate.is_file():
        raise RuntimeError("real corec builder-service plugin install fixture is missing")
    builder_install = builder_install_gate.read_text()
    for required in (
        '"builder-serve"',
        '"/api/v1/generations/plugins/install"',
        '"https://127.0.0.1:',
        '"--registry-ca-certificate"',
        '"verify"',
        "cached response on replay",
    ):
        if required not in builder_install:
            raise RuntimeError(f"real builder-service install fixture is missing {required}")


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
        "Fedora OpenSSL 3 runtime is missing; install openssl-libs (Fedora 45 provides it as openssl3-libs)",
        "this installer supports Debian 13 only",
        "this installer supports Debian 13 and Fedora only",
        "Fedora SELinux enforcing mode needs the signed HomeKhelper SELinux policy",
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
    """Keep Fedora preflight fail-closed and free of guessed SELinux grants."""
    installer = (ROOT / "packaging/install-debian.sh").read_text()
    runtime_check = 'if ! ldconfig -p 2>/dev/null | awk \'$1 == "libssl.so.3"'
    first_system_mutation = 'install --directory --owner root --group root --mode 0755 "$generation_directory"'
    if runtime_check not in installer:
        raise RuntimeError("Fedora installer must check the OpenSSL 3 runtime ABI")
    if installer.index(runtime_check) > installer.index(first_system_mutation):
        raise RuntimeError("Fedora OpenSSL runtime check must precede system changes")
    for required in (
        "if selinuxenabled; then",
        "$(getenforce) != Enforcing",
        "Fedora SELinux enforcing mode needs the signed HomeKhelper SELinux policy",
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
    helper = (ROOT / "crates/homekhelper-privileged/src/main.rs").read_text()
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
    if "TPM-backed LUKS boot unlock unit is missing from the signed package" not in verifier:
        raise RuntimeError("signed Debian release must require the LUKS boot unit template")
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
    """Prevent world-writable trust roots or key files from authorizing releases."""
    attestation = (ROOT / "tools/release_attest.sh").read_text()
    for expected in (
        "require_trust_directory \"$trust_directory\"",
        'require_trust_directory "$trust_directory" mutate',
        "require_trusted_key_file \"$trusted_key\" \"$trust_owner\"",
        "trust directory must not be group/world writable",
        "trusted key file must not be group/world writable",
        "trusted key owner must match its trust directory",
        "fingerprint PUBLIC_KEY",
        "EXPECTED_SHA256_FINGERPRINT",
        "public-key fingerprint does not match the independently verified fingerprint",
        "trust-add now requires an independently verified SHA-256 fingerprint",
    ):
        if expected not in attestation:
            raise RuntimeError(f"release trust-root hardening is missing: {expected}")
    if not attestation.index('install -m 0644 -- "$public_key" "$temporary_key"') < attestation.index(
        'actual_fingerprint=$(public_key_fingerprint "$temporary_key")'
    ) < attestation.index('mv -- "$temporary_key" "$destination"'):
        raise RuntimeError("trust import must fingerprint the copied key before making it trusted")
    test = (ROOT / "tools/release_attest_test.sh").read_text()
    if "wrong-fingerprint" not in test or "legacy import command" not in test:
        raise RuntimeError("release trust import tests must cover bad pins and legacy command migration")


def check_verified_debian_release_path() -> None:
    """Require the production wrapper to authenticate and confine archive extraction."""
    wrapper = (ROOT / "packaging/install-verified-debian.sh").read_text()
    online_installer = (ROOT / "packaging/install-from-url.sh").read_text()
    verifier = (ROOT / "packaging/verify-release.sh").read_text()
    for expected in (
        "--archive RELEASE.tar",
        "--trust-directory /etc/homekhelper/release-trust",
        '"$verify_helper"',
        'source "$input_validator"',
        'homekhelper_validate_release_inputs "$archive" "$manifest" "$signature"',
        "homekhelper_copy_release_inputs",
        '"$installer" --artifacts "$artifacts"',
        "mktemp -d /var/tmp/homekhelper-install.XXXXXXXX",
        '"$work_directory/release.tar"',
        '"$work_directory/release.manifest"',
        '"$work_directory/release.sig"',
        "--allow-unsupported-filesystem)",
        'fedora) installer="$package_root/packaging/install-fedora.sh" ;;',
    ):
        if expected not in wrapper:
            raise RuntimeError(f"verified Debian release wrapper is missing: {expected}")
    if not wrapper.index("homekhelper_validate_release_inputs") < wrapper.index(
        "homekhelper_copy_release_inputs"
    ) < wrapper.index('"$verify_helper"'):
        raise RuntimeError("release inputs must be size-checked and bounded before verification")
    for expected in (
        "--archive-url HTTPS_TAR_URL",
        "--proto '=https' --proto-redir '=https'",
        "--max-filesize",
        "--trust-directory",
        '"$verified_installer" "${install_arguments[@]}"',
        "homekhelper-v$version-$target",
    ):
        if expected not in online_installer:
            raise RuntimeError(f"HTTPS release installer is missing a security guard: {expected}")
    release_readiness = (ROOT / "docs/operations/release-readiness.md").read_text()
    for expected in (
        "--archive-url https://releases.example.invalid/HomeKhelper/v1.0.0/homekhelper-v1.0.0-linux-x86_64.tar",
        "Use the matching `linux-aarch64` filename on ARM64 hosts.",
        "the release public key must be pinned independently",
        "started once per accepted deployment job and remains inactive otherwise",
    ):
        if expected not in release_readiness:
            raise RuntimeError(f"Linux release instructions omit a required bootstrap detail: {expected}")
    if "curl --location" in online_installer or "curl -L" in online_installer:
        if "--proto-redir '=https'" not in online_installer:
            raise RuntimeError("HTTPS release redirects must remain HTTPS")
    input_validator = (ROOT / "packaging/release-inputs.sh").read_text()
    for expected in (
        "4294967296",
        "65536",
        "4096",
        "! -L $path",
        "os.O_NOFOLLOW | os.O_NONBLOCK",
        "os.fstat(source_fd)",
        "limit + 1 - copied",
        "os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW",
        "if destination_created:",
    ):
        if expected not in input_validator:
            raise RuntimeError(f"verified release input bounds are missing: {expected}")
    verify_position = verifier.index('"$attester" verify')
    extract_position = verifier.index("tar --extract --file")
    if verify_position >= extract_position:
        raise RuntimeError("release signature must be checked before archive extraction")
    for expected in (
        "archive contains an invalid path character",
        "archive may contain only regular files and directories",
        "archive contains duplicate members",
        "release target $release_target does not match this Linux host",
        "component worker binary requires both its service and socket units",
        "packaging/systemd/homekhelper-luks-boot@.service",
        'sha256sum --check --strict ARTIFACTS.sha256',
    ):
        if expected not in verifier:
            raise RuntimeError(f"verified release extraction is missing: {expected}")
    packager = (ROOT / "tools/release_package.sh").read_text()
    if '"$source_root/packaging/release-inputs.sh"' not in packager:
        raise RuntimeError("Linux release package must include the verified installer input validator")
    candidate = (ROOT / "tools/candidate_artifact.sh").read_text()
    vm_installer = (ROOT / "tools/install_vm_e2e.sh").read_text()
    verified_vm_installer = (ROOT / "tools/verified_install_vm_e2e.sh").read_text()
    package_test = (ROOT / "tools/release_package_test.sh").read_text()
    for expected in (
        "artifact_directory/homekhelper-wasm-component-worker",
        "binaries+=(homekhelper-wasm-component-worker)",
        "packaging/systemd/homekhelper-wasm-component-worker.service",
        "packaging/systemd/homekhelper-wasm-component-worker.socket",
    ):
        if expected not in packager:
            raise RuntimeError(f"release packager does not gate the optional component worker: {expected}")
    for script_name, script in (("candidate artifact builder", candidate), ("installer VM builder", vm_installer)):
        if "HOMEKHELPER_BUILD_WASM_COMPONENT_WORKER" not in script or "--features worker" not in script:
            raise RuntimeError(f"{script_name} must expose an explicit opt-in Wasmtime worker build")
    if "default Linux package contains only the flat Core-WASM runtime" not in package_test:
        raise RuntimeError("release-package test must cover the worker-free default artifact set")
    for expected in (
        "packaging/release-inputs.sh",
        "packaging/install-from-url.sh",
        "oversized-archive.log",
        "oversized-manifest.log",
        "oversized-signature.log",
        "installed artifacts: verified (",
    ):
        if expected not in verified_vm_installer:
            raise RuntimeError(f"signed installer VM test omits: {expected}")
    recovery_helper = (ROOT / "packaging/recover-debian-install.sh").read_text()
    for expected in (
        "homekhelper-installer-recovery-v1",
        "multiple unfinished transactions exist; preserve them and recover manually",
        "snapshot files exist without a complete manifest; preserving them for manual recovery",
        "recovery snapshot digest mismatch",
        "leaving changed file untouched after interrupted install",
        "systemctl restart",
        "restored daemon health endpoint returned a non-ok response",
        "restored daemon did not answer its local health endpoint after 30 attempts",
        "for health_attempt in {1..30}",
    ):
        if expected not in recovery_helper:
            raise RuntimeError(f"installer recovery helper is missing safety check: {expected}")
    diagnostics = (ROOT / "tools/installed_diagnostics.sh").read_text()
    if "interrupted install snapshot exists" not in diagnostics:
        raise RuntimeError("installed diagnostics must direct operators to pending recovery")
    for helper in (
        "usr/lib/homekhelper/recover-debian-install.sh",
        "usr/lib/homekhelper/installer-health.sh",
    ):
        if helper not in diagnostics:
            raise RuntimeError(f"installed diagnostics must verify the privileged helper: {helper}")
    recovery_test = ROOT / "tools/installer_recovery_test.sh"
    if not recovery_test.is_file():
        raise RuntimeError("temporary-root interrupted installer recovery regression is missing")
    vm_test = (ROOT / "tools/verified_install_vm_e2e.sh").read_text()
    for expected in (
        "HOMEKHELPER_RUN_VERIFIED_INSTALL_VM_E2E",
        "[[ $HOMEKHELPER_RUN_VERIFIED_INSTALL_VM_E2E == 1 ]]",
        "HOMEKHELPER_SIGNED_CANDIDATE_DIR",
        'candidate_artifact.sh" verify "$candidate_directory"',
        'candidate packaging differs from the current worktree',
        "candidate archive contains an unsafe path",
        "candidate archive contains an unexpected path",
        "candidate archive may contain only files and directories",
        "recover-debian-install.sh",
        "ssh_host == 127.0.0.1",
        "systemd-detect-virt --vm",
        'test "$VERSION_ID" = 13',
        "/var/lib/homekhelper-generations/current",
        '"$release_attester" sign',
        '"$trust" --enable',
        "release archive digest does not match signed manifest",
        "broken-release.tar",
        "rollback restored the previous files and service state",
        "homekhelper-wasm-component-worker.socket",
        "component worker service must be socket-activated",
        "previous_active_states",
        "previous_enable_states",
        "installed_unit_modes",
        '"${expected_hashes[$binary]}"',
        "diagnostics-pending.log",
        "interrupted install snapshot exists",
        'homekhelper-reproducible-archive.sh',
        "/usr/lib/homekhelper/recover-debian-install.sh --recover",
        "signed candidate install, same-payload successful upgrade, diagnostics, tamper rejection, failed-upgrade rollback and interrupted-update recovery passed",
    ):
        if expected not in vm_test:
            raise RuntimeError(f"signed installer VM coverage is missing: {expected}")
    candidate_gate = (ROOT / "tools/verified_install_candidate_vm_e2e.sh").read_text()
    for expected in (
        "HOMEKHELPER_RUN_VERIFIED_INSTALL_CANDIDATE_VM_E2E",
        '"${TMPDIR:-/var/tmp}/homekhelper-verified-candidate.XXXXXXXX"',
        "CARGO_BUILD_JOBS=1",
        "CARGO_NET_OFFLINE=true",
        "candidate_artifact.sh\" create",
        "verified_install_vm_e2e.sh",
        "candidate_artifact.sh\" verify",
    ):
        if expected not in candidate_gate:
            raise RuntimeError(f"fresh signed candidate VM gate is missing: {expected}")
    candidate_builder = (ROOT / "tools/candidate_artifact.sh").read_text()
    for expected in (
        'readonly signing_key="$stage_directory/.candidate-signing-key.pem"',
        'cp -- "$root_directory/LICENSE" "$stage_directory/LICENSE"',
        '"$stage_directory/packaging/homekhelper-release-attest.sh"',
        '"$stage_directory/packaging/homekhelper-diagnostics.sh"',
        '"$stage_directory/packaging/homekhelper-reproducible-archive.sh"',
        "LICENSE packaging target/debug target/release",
    ):
        if expected not in candidate_builder:
            raise RuntimeError(f"candidate artifact does not capture ephemeral signed install inputs: {expected}")
    if not (ROOT / "tools/candidate_artifact_test.sh").is_file():
        raise RuntimeError("local fake-Cargo candidate artifact regression is missing")
    harness = (ROOT / "tools/linux_v0_acceptance.sh").read_text()
    if 'export HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory"' not in harness:
        raise RuntimeError("full Linux acceptance must export its selected signed candidate")
    if "run make install-vm-e2e" not in harness or \
        "make verified-install-vm-e2e" not in harness or \
        'HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory"' not in harness:
        raise RuntimeError("full Linux acceptance must pass the selected signed candidate into both installer E2E gates")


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
