#!/usr/bin/env python3
"""Exercise a real TLS-protected Keycloak authorization-code flow in a VM."""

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


BASE_URL = os.environ.get("HOMEKHELPER_OIDC_BASE_URL", "http://127.0.0.1:9081")
ISSUER_PREFIX = os.environ.get("HOMEKHELPER_OIDC_ISSUER_PREFIX", "https://localhost:8443/")
PASSWORD = os.environ["HOMEKHELPER_OIDC_TEST_PASSWORD"]
CHROMIUM = os.environ.get("HOMEKHELPER_CHROMIUM", "/usr/bin/chromium")
CA_CERTIFICATE = Path(os.environ["HOMEKHELPER_OIDC_CA_CERTIFICATE"])
ATTEMPTS = int(os.environ.get("HOMEKHELPER_OIDC_TEST_ATTEMPTS", "1"))


def wait_for_location(devtools: DevTools, prefix: str, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    location = "unknown"
    while time.monotonic() < deadline:
        location = evaluate(devtools, "document.location.href")
        if location.startswith(prefix):
            return location
        time.sleep(0.2)
    parsed = urlsplit(location)
    safe_location = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    raise RuntimeError(
        f"browser did not navigate to {prefix}; current location: {safe_location}"
    )


def wait_for_home(devtools: DevTools, base_url: str, timeout: float) -> str:
    """Wait for the callback's final shell redirect, not merely a same-origin callback URL."""
    expected = urlsplit(base_url)
    deadline = time.monotonic() + timeout
    location = "unknown"
    while time.monotonic() < deadline:
        location = evaluate(devtools, "document.location.href")
        current = urlsplit(location)
        if (
            current.scheme == expected.scheme
            and current.netloc == expected.netloc
            and current.path == "/"
        ):
            return location
        time.sleep(0.2)
    parsed = urlsplit(location)
    safe_location = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    body = evaluate(devtools, "document.body?.innerText ?? ''")
    raise RuntimeError(
        "browser did not finish the OIDC callback; "
        f"current location: {safe_location}; body={body[:300]!r}"
    )


def run_attempt() -> None:
    profile = Path(f"/tmp/homekhelper-oidc-browser-{secrets.token_hex(12)}")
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
            "HomeKhelper OIDC test CA",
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
        devtools.command(
            "Page.navigate", url=f"{BASE_URL}/api/v1/auth/oidc/keycloak/start"
        )
        wait_for_location(devtools, ISSUER_PREFIX, 20)
        form_present = False
        for _ in range(50):
            form_present = evaluate(
                devtools,
                "Boolean(document.querySelector('#username') && document.querySelector('#password') && document.querySelector('#kc-form-login'))",
            )
            if form_present:
                break
            time.sleep(0.1)
        if not form_present:
            body = evaluate(devtools, "document.body?.innerText ?? ''")
            raise RuntimeError(f"Keycloak login form was not rendered: {body[:500]}")
        evaluate(
            devtools,
            """(() => {
                document.querySelector('#username').value = 'oidc-test-user';
                document.querySelector('#password').value = %s;
                document.querySelector('#kc-form-login').submit();
                return 'submitted';
            })()"""
            % json.dumps(PASSWORD),
        )
        wait_for_home(devtools, BASE_URL, 30)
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
            cookies = devtools.command("Network.getAllCookies").get("cookies", [])
            cookie_metadata = [
                {
                    "name": cookie.get("name"),
                    "domain": cookie.get("domain"),
                    "path": cookie.get("path"),
                    "secure": cookie.get("secure"),
                    "sameSite": cookie.get("sameSite"),
                }
                for cookie in cookies
            ]
            raise RuntimeError(
                "OIDC callback did not establish a browser session: "
                f"status={session['status']}, body={session['body']}, "
                f"cookies={cookie_metadata}"
            )
        subject = session["body"].get("subject", {})
        if subject.get("administrator"):
            raise RuntimeError("OIDC user was incorrectly granted administrator access")
        if not subject.get("username", "").startswith("oidc-"):
            raise RuntimeError("OIDC callback did not create an external identity")
        groups = subject.get("groups", [])
        if "oidc:keycloak:family" not in groups:
            raise RuntimeError(
                "OIDC callback did not preserve and namespace the Keycloak family group: "
                f"groups={groups}"
            )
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


def main() -> None:
    if ATTEMPTS < 1 or ATTEMPTS > 3:
        raise RuntimeError("HOMEKHELPER_OIDC_TEST_ATTEMPTS must be between 1 and 3")
    last_error: Exception | None = None
    for attempt in range(1, ATTEMPTS + 1):
        try:
            run_attempt()
            print("Keycloak HTTPS OIDC VM integration test passed.")
            return
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            last_error = error
            if attempt == ATTEMPTS:
                break
            print(
                f"Keycloak OIDC browser attempt {attempt}/{ATTEMPTS} failed; retrying: {error}",
                flush=True,
            )
            time.sleep(1)
    assert last_error is not None
    raise last_error


if __name__ == "__main__":
    main()
