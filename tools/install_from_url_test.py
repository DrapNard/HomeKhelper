#!/usr/bin/env python3
"""Exercise the HTTPS installer against loopback TLS and a disposable signed release."""

from __future__ import annotations

import http.server
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import threading


ROOT = Path(__file__).resolve().parents[1]
VERSION = "1.2.3"
TARGET = "linux-x86_64"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
PACKAGE = f"homekhelper-{VERSION}-{TARGET}"
RELEASE = f"homekhelper-v{VERSION}-{TARGET}"


def run(command: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
    )


def require_ok(result: subprocess.CompletedProcess[str], label: str) -> None:
    if result.returncode != 0:
        raise RuntimeError(f"{label} failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")


def make_fixture(root: Path) -> tuple[Path, Path, Path, Path, Path]:
    """Create the download server, signed package, trusted key, and install recorder."""
    packaging = root / "packaging"
    package_root = root / "package" / PACKAGE
    server_root = root / "server" / "release"
    trust = root / "trust"
    install_log = root / "install.log"
    for directory in (packaging, package_root / "artifacts", package_root / "packaging/systemd", server_root, trust):
        directory.mkdir(parents=True, exist_ok=True)
    trust.chmod(0o700)

    # The fixture keeps both real verification stages. Only the final distro installer is a
    # recorder, and the copied privileged entrypoints have their host-root guard removed so this
    # integration test can run as an ordinary developer account without changing the host.
    online_text = (ROOT / "packaging/install-from-url.sh").read_text()
    online_guard = "[[ $EUID -eq 0 ]] || fail 'run this installer as root'"
    if online_text.count(online_guard) != 1:
        raise RuntimeError("could not locate online installer root guard for test fixture")
    (packaging / "install-from-url.sh").write_text(online_text.replace(online_guard, ": # fixture-only privilege-gate bypass", 1))
    (packaging / "install-from-url.sh").chmod(0o755)

    verified_text = (ROOT / "packaging/install-verified-debian.sh").read_text()
    if verified_text.count(online_guard) != 1:
        raise RuntimeError("could not locate verified installer root guard for test fixture")
    verified_text = verified_text.replace(online_guard, ": # fixture-only privilege-gate bypass", 1)
    distro_block = '''if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
else
    fail 'cannot determine the Linux distribution'
fi'''
    if verified_text.count(distro_block) != 1:
        raise RuntimeError("could not locate distro detection block for test fixture")
    verified_text = verified_text.replace(
        distro_block,
        '''[[ -r ${HOMEKHELPER_TEST_OS_RELEASE:-} ]] || fail 'test distro fixture is missing'
. "$HOMEKHELPER_TEST_OS_RELEASE"''',
        1,
    )
    (packaging / "install-verified-debian.sh").write_text(verified_text)
    (packaging / "install-verified-debian.sh").chmod(0o755)

    for name in ("verify-release.sh", "release-inputs.sh", "recover-debian-install.sh"):
        shutil.copy2(ROOT / "packaging" / name, packaging / name)
    shutil.copy2(
        ROOT / "packaging/recover-debian-install.sh",
        package_root / "packaging/recover-debian-install.sh",
    )
    (package_root / "packaging/recover-debian-install.sh").chmod(0o755)
    shutil.copy2(ROOT / "tools/release_attest.sh", packaging / "homekhelper-release-attest.sh")
    (packaging / "homekhelper-release-attest.sh").chmod(0o755)

    installer = package_root / "packaging/install-debian.sh"
    installer.write_text(
        "#!/usr/bin/env bash\n"
        "set -Eeuo pipefail\n"
        'printf \'%s\\n\' "$*" >> "$HOMEKHELPER_INSTALL_LOG"\n'
    )
    installer.chmod(0o755)
    fedora_installer = package_root / "packaging/install-fedora.sh"
    fedora_installer.write_text("#!/usr/bin/env bash\nexit 97\n")
    fedora_installer.chmod(0o755)
    # The signed package must carry the same HTTPS entrypoint and the required systemd units.
    shutil.copy2(ROOT / "packaging/install-from-url.sh", package_root / "packaging/install-from-url.sh")
    (package_root / "packaging/install-from-url.sh").chmod(0o755)
    for unit in (
        "homekhelperd.service",
        "homekhelper-buildd@.service",
        "homekhelper-builder.service",
        "mnt-homekhelper-storage.mount",
        "homekhelper-luks-boot@.service",
    ):
        shutil.copy2(ROOT / "packaging/systemd" / unit, package_root / "packaging/systemd" / unit)

    for binary in (
        "homekhelperd",
        "homekhelper-privileged",
        "homekhelper-webdav",
        "homekhelper-generation-resolver",
        "homekhelper-buildd",
        "homectl",
        "corec",
    ):
        shutil.copy2("/bin/true", package_root / "artifacts" / binary)
        (package_root / "artifacts" / binary).chmod(0o755)
    artifact_paths = [
        f"artifacts/{path.name}" for path in sorted((package_root / "artifacts").glob("*"))
    ]
    inventory = subprocess.run(
        ["sha256sum", *artifact_paths],
        check=True,
        capture_output=True,
        text=True,
        cwd=package_root,
    )
    (package_root / "ARTIFACTS.sha256").write_text(inventory.stdout)
    (package_root / "RELEASE-METADATA.txt").write_text(
        f"format homekhelper-release-package-v1\nversion {VERSION}\ntarget {TARGET}\n"
        f"commit {COMMIT}\ntag v{VERSION}\n"
    )
    shutil.copy2(ROOT / "LICENSE", package_root / "LICENSE")

    archive = server_root / f"{RELEASE}.tar"
    with tarfile.open(archive, "w") as bundle:
        bundle.add(root / "package" / PACKAGE, arcname=PACKAGE)
    manifest = server_root / f"{RELEASE}.manifest"
    signature = server_root / f"{RELEASE}.sig"
    private_key = root / "release-key.pem"
    public_key = root / "release-key.pub.pem"
    require_ok(
        run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)]),
        "generate fixture signer",
    )
    private_key.chmod(0o600)
    require_ok(
        run(["openssl", "pkey", "-in", str(private_key), "-pubout", "-out", str(public_key)]),
        "derive fixture public key",
    )
    attester = ROOT / "tools/release_attest.sh"
    fingerprint = run([str(attester), "fingerprint", str(public_key)])
    require_ok(fingerprint, "fingerprint fixture key")
    require_ok(
        run([str(attester), "trust-add", str(public_key), "fixture", str(trust), fingerprint.stdout.strip()]),
        "pin fixture key",
    )
    require_ok(
        run(
            [
                str(attester),
                "sign",
                str(archive),
                str(manifest),
                str(signature),
                str(private_key),
                "fixture",
                VERSION,
                TARGET,
                COMMIT,
            ]
        ),
        "sign fixture release",
    )
    return packaging, server_root, trust, install_log, private_key


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="homekhelper-install-url-") as temporary:
        root = Path(temporary)
        packaging, server_root, trust, install_log, _ = make_fixture(root)
        cert = root / "server.pem"
        key = root / "server-key.pem"
        require_ok(
            run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-keyout",
                    str(key),
                    "-out",
                    str(cert),
                    "-subj",
                    "/CN=127.0.0.1",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                ]
            ),
            "generate loopback TLS certificate",
        )

        http_requests: list[str] = []

        class ReleaseHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
                if isinstance(self.server, RedirectServer):
                    http_requests.append(self.path)
                    self.send_error(404)
                    return
                if self.path.startswith("/downgrade/"):
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{http_server.server_port}/must-not-fetch")
                    self.end_headers()
                    return
                name = self.path.removeprefix("/release/")
                if name not in {f"{RELEASE}.tar", f"{RELEASE}.manifest", f"{RELEASE}.sig"}:
                    self.send_error(404)
                    return
                path = server_root / name
                data = path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, _format: str, *_args: object) -> None:
                return

        class RedirectServer(http.server.ThreadingHTTPServer):
            pass

        tls_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ReleaseHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        tls_server.socket = context.wrap_socket(tls_server.socket, server_side=True)
        http_server = RedirectServer(("127.0.0.1", 0), ReleaseHandler)
        tls_thread = threading.Thread(target=tls_server.serve_forever, daemon=True)
        http_thread = threading.Thread(target=http_server.serve_forever, daemon=True)
        tls_thread.start()
        http_thread.start()

        env = os.environ.copy()
        env["CURL_CA_BUNDLE"] = str(cert)
        env["HOMEKHELPER_TEST_OS_RELEASE"] = str(root / "test-os-release")
        env["HOMEKHELPER_INSTALL_LOG"] = str(install_log)
        Path(env["HOMEKHELPER_TEST_OS_RELEASE"]).write_text('ID=debian\nVERSION_ID="13"\n')
        install_log.write_text("")
        base = f"https://127.0.0.1:{tls_server.server_port}"
        command = [
            str(packaging / "install-from-url.sh"),
            "--base-url",
            f"{base}/release",
            "--version",
            VERSION,
            "--trust-directory",
            str(trust),
            "--enable",
        ]
        insecure_archive_url = run(
            [
                str(packaging / "install-from-url.sh"),
                "--archive-url",
                f"http://127.0.0.1:{tls_server.server_port}/release/{RELEASE}.tar",
                "--trust-directory",
                str(trust),
            ],
            env=env,
        )
        if insecure_archive_url.returncode == 0 or "archive URL must be HTTPS" not in insecure_archive_url.stderr:
            raise RuntimeError("archive-url form accepted an insecure HTTP URL")
        archive_command = [
            str(packaging / "install-from-url.sh"),
            "--archive-url",
            f"{base}/release/{RELEASE}.tar",
            "--trust-directory",
            str(trust),
            "--enable",
        ]

        try:
            # Corrupt signature: all bytes arrive over trusted loopback TLS, but the real verifier
            # must stop before the signed package's distro installer can run.
            signature_path = server_root / f"{RELEASE}.sig"
            valid_signature = signature_path.read_bytes()
            signature_path.write_bytes(b"not an Ed25519 signature\n")
            bad_signature = run(command, env=env)
            if bad_signature.returncode == 0 or install_log.read_text():
                raise RuntimeError("invalid release signature reached the distro installer")
            signature_path.write_bytes(valid_signature)

            # The fully signed HTTPS path reaches only the fixture distro installer, proving URL
            # downloads and the signature-checked extraction wrapper compose end to end.
            installed = run(archive_command, env=env)
            require_ok(installed, "signed HTTPS install path")
            calls = install_log.read_text().splitlines()
            if len(calls) != 1 or not calls[0].endswith("--enable") or "--artifacts " not in calls[0]:
                raise RuntimeError(f"signed install did not forward expected installer arguments: {calls!r}")

            # Curl must reject an HTTPS→HTTP redirect before the local HTTP endpoint is reached.
            downgrade = run(
                [
                    str(packaging / "install-from-url.sh"),
                    "--archive-url",
                    f"{base}/downgrade/{RELEASE}.tar",
                    "--trust-directory",
                    str(trust),
                ],
                env=env,
            )
            if downgrade.returncode == 0 or http_requests or len(install_log.read_text().splitlines()) != 1:
                raise RuntimeError(
                    "HTTPS-to-HTTP downgrade was followed or reached the installer: "
                    f"rc={downgrade.returncode}, http={http_requests!r}, installs={install_log.read_text().splitlines()!r}"
                )
        finally:
            tls_server.shutdown()
            http_server.shutdown()
            tls_server.server_close()
            http_server.server_close()
            tls_thread.join(timeout=2)
            http_thread.join(timeout=2)

    print("signed HTTPS install, signature-before-install, and HTTPS-only redirect checks passed.")


if __name__ == "__main__":
    main()
