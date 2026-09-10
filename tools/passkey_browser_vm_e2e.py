#!/usr/bin/env python3
"""Exercise a complete HTTPS WebAuthn registration and login using Chromium's virtual authenticator."""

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


BASE_URL = os.environ["HOMEKHELPER_PASSKEY_BASE_URL"]
PASSWORD = os.environ["HOMEKHELPER_PASSKEY_TEST_PASSWORD"]
CA_CERTIFICATE = Path(os.environ["HOMEKHELPER_PASSKEY_CA_CERTIFICATE"])
CHROMIUM = os.environ.get("HOMEKHELPER_CHROMIUM", "/usr/bin/chromium")


def main() -> None:
    profile = Path(f"/tmp/homekhelper-passkey-browser-{secrets.token_hex(12)}")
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
            "HomeKhelper passkey test CA",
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
        devtools.command("Page.navigate", url=BASE_URL)
        for _ in range(50):
            if evaluate(devtools, "document.location.href").startswith(BASE_URL):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("Chromium did not navigate to the HomeKhelper HTTPS origin")
        devtools.command("WebAuthn.enable")
        authenticator = devtools.command(
            "WebAuthn.addVirtualAuthenticator",
            options={
                "protocol": "ctap2",
                "transport": "internal",
                "hasResidentKey": True,
                "hasUserVerification": True,
                "isUserVerified": True,
                "automaticPresenceSimulation": True,
            },
        )["authenticatorId"]
        result_value = evaluate(
                devtools,
                f"""(async () => {{
                    const password = {json.dumps(PASSWORD)};
                    const bytes = (value) => Uint8Array.from(
                      atob(value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=')),
                      character => character.charCodeAt(0),
                    );
                    const options = (value) => {{
                      const publicKey = structuredClone(value.publicKey || value);
                      publicKey.challenge = bytes(publicKey.challenge);
                      if (publicKey.user?.id) publicKey.user.id = bytes(publicKey.user.id);
                      for (const name of ['allowCredentials', 'excludeCredentials']) {{
                        for (const credential of publicKey[name] || []) credential.id = bytes(credential.id);
                      }}
                      return publicKey;
                    }};
                    const encode = (value) => {{
                      let binary = '';
                      new Uint8Array(value).forEach(byte => {{ binary += String.fromCharCode(byte); }});
                      return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
                    }};
                    const credentialJson = (credential) => {{
                      if (typeof credential.toJSON === 'function') return credential.toJSON();
                      const response = credential.response;
                      const result = {{id: credential.id, rawId: encode(credential.rawId), type: credential.type,
                        response: {{clientDataJSON: encode(response.clientDataJSON)}}}};
                      if (response.attestationObject) result.response.attestationObject = encode(response.attestationObject);
                      else {{
                        result.response.authenticatorData = encode(response.authenticatorData);
                        result.response.signature = encode(response.signature);
                        if (response.userHandle) result.response.userHandle = encode(response.userHandle);
                      }}
                      return result;
                    }};
                    const bootstrap = await fetch('/api/v1/auth/bootstrap', {{
                      method: 'POST', headers: {{'content-type': 'application/json'}},
                      body: JSON.stringify({{username: 'passkey-test', display_name: 'Passkey Test', password}}),
                    }});
                    if (bootstrap.status !== 201) throw new Error(`bootstrap ${{bootstrap.status}}`);
                    const passwordLogin = await fetch('/api/v1/auth/login', {{
                      method: 'POST', headers: {{'content-type': 'application/json'}},
                      body: JSON.stringify({{username: 'passkey-test', password}}),
                    }});
                    const initialSession = await passwordLogin.json();
                    if (passwordLogin.status !== 200) throw new Error(`password login ${{passwordLogin.status}}`);
                    const registrationStart = await fetch('/api/v1/auth/passkeys/register/start', {{
                      method: 'POST', headers: {{'x-csrf-token': initialSession.csrf_token}},
                    }});
                    const registration = await registrationStart.json();
                    if (registrationStart.status !== 200) throw new Error(`registration start ${{registrationStart.status}}`);
                    const credential = await navigator.credentials.create({{publicKey: options(registration.public_key)}});
                    const registrationFinish = await fetch('/api/v1/auth/passkeys/register/finish', {{
                      method: 'POST', headers: {{'content-type': 'application/json', 'x-csrf-token': initialSession.csrf_token}},
                      body: JSON.stringify({{ceremony_id: registration.ceremony_id, credential: credentialJson(credential)}}),
                    }});
                    if (registrationFinish.status !== 200) throw new Error(`registration finish ${{registrationFinish.status}}`);
                    const logout = await fetch('/api/v1/auth/logout', {{
                      method: 'POST', headers: {{'x-csrf-token': initialSession.csrf_token}},
                    }});
                    if (logout.status !== 200) throw new Error(`logout ${{logout.status}}`);
                    const loginStart = await fetch('/api/v1/auth/passkeys/login/start', {{
                      method: 'POST', headers: {{'content-type': 'application/json'}},
                      body: JSON.stringify({{username: 'passkey-test'}}),
                    }});
                    const login = await loginStart.json();
                    if (loginStart.status !== 200) throw new Error(`passkey login start ${{loginStart.status}}`);
                    const assertion = await navigator.credentials.get({{publicKey: options(login.public_key)}});
                    const loginFinish = await fetch('/api/v1/auth/passkeys/login/finish', {{
                      method: 'POST', headers: {{'content-type': 'application/json'}},
                      body: JSON.stringify({{ceremony_id: login.ceremony_id, credential: credentialJson(assertion)}}),
                    }});
                    const session = await loginFinish.json();
                    return JSON.stringify({{registration: registrationFinish.status, login: loginFinish.status, username: session.subject?.username}});
                }})()""",
            )
        result = json.loads(result_value) if isinstance(result_value, str) else result_value
        if result != {"registration": 200, "login": 200, "username": "passkey-test"}:
            raise RuntimeError(f"unexpected passkey ceremony result: {result}")
        devtools.command("WebAuthn.removeVirtualAuthenticator", authenticatorId=authenticator)
        print("Passkey HTTPS browser VM integration test passed.")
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
