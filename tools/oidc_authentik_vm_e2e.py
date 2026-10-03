#!/usr/bin/env python3
"""Exercise the Authentik authorization-code browser flow in the disposable VM fixture."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import time
from urllib.parse import urlsplit

from ui_browser_vm_e2e import DevTools, evaluate, page_websocket_url


BASE_URL = os.environ["HOMEKHELPER_OIDC_BASE_URL"]
ISSUER_PREFIX = os.environ["HOMEKHELPER_OIDC_ISSUER_PREFIX"]
PASSWORD_FILE = Path(os.environ["HOMEKHELPER_OIDC_TEST_PASSWORD_FILE"])
CA_CERTIFICATE = Path(os.environ["HOMEKHELPER_OIDC_CA_CERTIFICATE"])
CHROMIUM = os.environ.get("HOMEKHELPER_CHROMIUM", "/usr/bin/chromium")


def wait_for_location(devtools: DevTools, prefix: str, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    location = "unknown"
    while time.monotonic() < deadline:
        location = evaluate(devtools, "document.location.href")
        if location.startswith(prefix):
            return location
        time.sleep(0.2)
    parsed = urlsplit(location)
    raise RuntimeError(
        f"browser did not navigate to {prefix}; current location="
        f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    )


def wait_for(devtools: DevTools, expression: str, timeout: float, label: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if evaluate(devtools, expression):
            return
        time.sleep(0.15)
    body = evaluate(devtools, "document.body?.innerText ?? ''")
    raise RuntimeError(f"Authentik {label} was not rendered: {body[:800]}")


def enter_and_submit(devtools: DevTools, selector: str, value: str, label: str) -> None:
    """Type into the focused Authentik stage like a browser user.

    Authentik's FlowInterface owns the controls through web components.  Calling
    ``HTMLFormElement.requestSubmit`` bypasses its event handlers and performs a native GET,
    which leaves the browser on the authentication flow and can put the password in the query
    string. CDP text entry followed by a component submit-button click preserves the normal POST
    flow instead.
    """
    focused = evaluate(
        devtools,
        """(() => {
            const input = document.querySelector(%s);
            if (!input) return false;
            input.focus();
            return document.activeElement === input;
        })()"""
        % json.dumps(selector),
    )
    if focused is not True:
        raise RuntimeError(f"Authentik {label} could not be focused")
    devtools.command("Input.insertText", text=value)
    # Do not use requestSubmit(): it bypasses Authentik's component listener and can cause a
    # native GET. A click runs the same FlowInterface handler as a human pressing Continue.
    submitted = evaluate(
        devtools,
        """(() => {
            const input = document.querySelector(%s);
            const submit = input?.closest('form')?.querySelector('button[type=submit]:not([disabled]), input[type=submit]:not([disabled])')
                ?? document.querySelector('button[type=submit]:not([disabled]), input[type=submit]:not([disabled])');
            if (!submit) return false;
            submit.click();
            return true;
        })()"""
        % json.dumps(selector),
    )
    if submitted is not True:
        raise RuntimeError(f"Authentik {label} submit control was unavailable")


def main() -> None:
    password = PASSWORD_FILE.read_text(encoding="utf-8").strip()
    if not password:
        raise RuntimeError("fixture user password file is empty")
    profile = Path(f"/tmp/homekhelper-authentik-browser-{secrets.token_hex(12)}")
    nss_database = profile / ".pki" / "nssdb"
    nss_database.mkdir(parents=True)
    subprocess.run(["certutil", "-N", "-d", f"sql:{nss_database}", "--empty-password"], check=True)
    subprocess.run(
        [
            "certutil", "-A", "-d", f"sql:{nss_database}", "-n", "HomeKhelper Authentik test CA",
            "-t", "C,,", "-i", str(CA_CERTIFICATE),
        ],
        check=True,
    )
    reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    reservation.bind(("127.0.0.1", 0))
    debug_port = reservation.getsockname()[1]
    reservation.close()
    process = subprocess.Popen(
        [
            CHROMIUM, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
            f"--user-data-dir={profile}", "--remote-debugging-address=127.0.0.1",
            f"--remote-debugging-port={debug_port}", BASE_URL,
        ],
        env={**os.environ, "HOME": str(profile)}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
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
        devtools.command("Page.navigate", url=f"{BASE_URL}/api/v1/auth/oidc/authentik/start")
        wait_for_location(devtools, ISSUER_PREFIX, 25)
        # The default Authentik identification stage uses uid_field.  The fallbacks keep this test
        # compatible with current releases whose default template labels it username or email.
        wait_for(
            devtools,
            "Boolean(document.querySelector('[name=uid_field], [name=username], input[type=email]'))",
            20,
            "identification field",
        )
        enter_and_submit(
            devtools,
            "[name=uid_field], [name=username], input[type=email]",
            "oidc-test-user",
            "identification field",
        )
        wait_for(
            devtools,
            "Boolean(document.querySelector('input[type=password]'))",
            20,
            "password field",
        )
        # Authentik can replace the stage DOM immediately after its password field first becomes
        # visible. Re-resolve the field briefly rather than retaining a stale DOM node between
        # the wait and submit steps.
        for _ in range(30):
            if evaluate(devtools, "Boolean(document.querySelector('input[type=password]'))"):
                enter_and_submit(devtools, "input[type=password]", password, "password field")
                break
            time.sleep(0.15)
        else:
            raise RuntimeError("Authentik password form disappeared before it could be submitted")
        wait_for_location(devtools, f"{BASE_URL}/", 35)
        session = json.loads(
            evaluate(
                devtools,
                """(async () => {
                    const response = await fetch('/api/v1/auth/session');
                    return JSON.stringify({status: response.status, body: await response.json()});
                })()""",
            )
        )
        if session["status"] != 200:
            raise RuntimeError(f"OIDC callback did not establish browser session: {session}")
        subject = session["body"].get("subject", {})
        if subject.get("administrator"):
            raise RuntimeError("Authentik OIDC user was incorrectly granted administrator access")
        if not subject.get("username", "").startswith("oidc-"):
            raise RuntimeError("OIDC callback did not create an external identity")
        if "oidc:authentik:family" not in subject.get("groups", []):
            raise RuntimeError(f"Authenik group mapping was missing: {subject.get('groups', [])}")
        print("Authentik HTTPS OIDC VM integration test passed.")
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
