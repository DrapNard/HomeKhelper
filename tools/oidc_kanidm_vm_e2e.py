#!/usr/bin/env python3
"""Exercise a real TLS-protected Kanidm authorization-code flow in a VM."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import time

from ui_browser_vm_e2e import DevTools, evaluate, page_websocket_url


BASE_URL = os.environ["HOMEKHELPER_OIDC_BASE_URL"]
ISSUER_ORIGIN = os.environ["HOMEKHELPER_OIDC_ISSUER_ORIGIN"]
PASSWORD_FILE = Path(os.environ["HOMEKHELPER_OIDC_TEST_PASSWORD_FILE"])
CA_CERTIFICATE = Path(os.environ["HOMEKHELPER_OIDC_CA_CERTIFICATE"])
CHROMIUM = os.environ.get("HOMEKHELPER_CHROMIUM", "/usr/bin/chromium")


def wait_for_origin(devtools: DevTools, origin: str, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if evaluate(devtools, "document.location.origin") == origin:
            return
        time.sleep(0.2)
    raise RuntimeError(f"browser did not navigate to the expected origin {origin}")


def main() -> None:
    password = PASSWORD_FILE.read_text(encoding="utf-8").strip()
    if not password:
        raise RuntimeError("Kanidm test password is empty")

    profile = Path(f"/tmp/homekhelper-kanidm-browser-{secrets.token_hex(12)}")
    nss_database = profile / ".pki" / "nssdb"
    nss_database.mkdir(parents=True)
    subprocess.run(
        ["certutil", "-N", "-d", f"sql:{nss_database}", "--empty-password"],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "certutil",
            "-A",
            "-d",
            f"sql:{nss_database}",
            "-n",
            "HomeKhelper Kanidm test CA",
            "-t",
            "C,,",
            "-i",
            str(CA_CERTIFICATE),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    reservation.bind(("127.0.0.1", 0))
    debug_port = reservation.getsockname()[1]
    reservation.close()
    process = subprocess.Popen(
        [
            CHROMIUM,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            f"--user-data-dir={profile}",
            "--remote-debugging-address=127.0.0.1",
            f"--remote-debugging-port={debug_port}",
            BASE_URL,
        ],
        env={**os.environ, "HOME": str(profile)},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    devtools: DevTools | None = None
    try:
        for _ in range(50):
            try:
                devtools = DevTools(page_websocket_url(debug_port))
                break
            except OSError:
                time.sleep(0.1)
        if devtools is None:
            raise RuntimeError("Chromium DevTools endpoint did not start")
        devtools.command("Page.enable")
        devtools.command("Page.navigate", url=f"{BASE_URL}/api/v1/auth/oidc/kanidm/start")
        wait_for_origin(devtools, ISSUER_ORIGIN, 20)

        # Kanidm first presents an OAuth continuation button, then its credential form.
        evaluate(devtools, "document.querySelector('button')?.click()")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            has_login_form = evaluate(
                devtools,
                "Boolean(document.querySelector('#username') && document.querySelector('#password'))",
            )
            if has_login_form:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("Kanidm login form was not rendered")
        evaluate(
            devtools,
            """(() => {
                document.querySelector('#username').value = 'idm_admin';
                document.querySelector('#password').value = %s;
                document.querySelector('button[type=submit]').click();
            })()"""
            % json.dumps(password),
        )

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if evaluate(devtools, "document.location.origin") == BASE_URL:
                break
            # A consent page, if a Kanidm release enables it by default, has one submit button.
            if evaluate(devtools, "Boolean(document.querySelector('button[type=submit]'))"):
                evaluate(devtools, "document.querySelector('button[type=submit]').click()")
            time.sleep(0.2)
        else:
            raise RuntimeError("Kanidm flow did not return to HomeKhelper")

        session = json.loads(
            evaluate(
                devtools,
                """(async () => {
                    const response = await fetch('/api/v1/auth/session');
                    const body = await response.json().catch(() => ({}));
                    return JSON.stringify({
                        status: response.status,
                        administrator: Boolean(body.subject?.administrator),
                        external: Boolean(body.subject?.username?.startsWith('oidc-')),
                    });
                })()""",
            )
        )
        if session != {"status": 200, "administrator": False, "external": True}:
            raise RuntimeError("Kanidm OIDC did not create a non-administrator external session")
        print("Kanidm HTTPS OIDC VM integration test passed.")
    finally:
        if devtools is not None:
            devtools.close()
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        shutil.rmtree(profile, ignore_errors=True)


if __name__ == "__main__":
    main()
