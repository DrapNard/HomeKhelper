#!/usr/bin/env python3
"""Run the loopback-only real corec builder/plugin-install integration fixture."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile

from builder_service_install_fixture import _require_debian_13_kvm, run_builder_service_install_e2e


ROOT = Path(__file__).resolve().parents[1]


def _openssl(*arguments: str) -> None:
    subprocess.run(["openssl", *arguments], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main() -> None:
    if os.name != "posix" or os.geteuid() != 0:
        raise SystemExit("the builder service integration fixture runs as root in an isolated Linux test environment")
    # corec only accepts a regular production release daemon, and the debug build is larger than
    # the builder's bounded generation artifact limit. Keep the fixture aligned with that contract.
    daemon = ROOT / "target/release/homekhelperd"
    corec = ROOT / "target/debug/corec"
    if not daemon.is_file() or not corec.is_file():
        raise SystemExit("build the release daemon and corec before running this fixture")
    systemd_activation = os.environ.get("HOMEKHELPER_RUN_PLUGIN_BUILDD_ACTIVATION_E2E") == "1"
    if systemd_activation:
        _require_debian_13_kvm()
    if systemd_activation and not Path("/var/lib").is_dir():
        raise SystemExit("the installed-buildd activation fixture must run inside the disposable Debian VM")
    with tempfile.TemporaryDirectory(
        prefix="homekhelper-plugin-buildd-activation-e2e-" if systemd_activation
        else "homekhelper-builder-service-e2e-",
        dir="/var/lib" if systemd_activation else None,
    ) as temporary:
        root = Path(temporary)
        ca_key = root / "ca.key"
        ca_certificate = root / "ca.pem"
        server_key = root / "server.key"
        server_csr = root / "server.csr"
        server_certificate = root / "server.pem"
        extensions = root / "server.ext"
        _openssl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key),
            "-out", str(ca_certificate), "-days", "2", "-subj", "/CN=HomeKhelper loopback test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )
        _openssl(
            "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(server_key),
            "-out", str(server_csr), "-subj", "/CN=127.0.0.1",
        )
        extensions.write_text(
            "subjectAltName=IP:127.0.0.1\n"
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
        )
        _openssl(
            "x509", "-req", "-in", str(server_csr), "-CA", str(ca_certificate), "-CAkey", str(ca_key),
            "-CAcreateserial", "-out", str(server_certificate), "-days", "1", "-sha256",
            "-extfile", str(extensions),
        )
        run_builder_service_install_e2e(
            corec=corec,
            daemon=daemon,
            root=root,
            ca_certificate=ca_certificate,
            server_certificate=server_certificate,
            server_key=server_key,
            systemd_activation=systemd_activation,
        )


if __name__ == "__main__":
    main()
