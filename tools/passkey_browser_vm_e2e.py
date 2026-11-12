#!/usr/bin/env python3
"""Exercise HTTPS passkey login and administrator step-up in Chromium's virtual authenticator."""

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
RECOVERY_CODE = os.environ["HOMEKHELPER_PASSKEY_RECOVERY_CODE"]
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
                    if (loginFinish.status !== 200) throw new Error(`passkey login finish ${{loginFinish.status}}`);

                    const beginElevation = async (csrfToken) => {{
                      const response = await fetch('/api/v1/auth/host-access-token/challenge', {{
                        method: 'POST',
                        headers: {{'content-type': 'application/json', 'x-csrf-token': csrfToken}},
                        body: JSON.stringify({{password}}),
                      }});
                      const challenge = await response.json();
                      if (response.status !== 200 || challenge.requires_passkey !== true ||
                          !challenge.ceremony_id || !challenge.public_key || challenge.token) {{
                        throw new Error(`administrator step-up challenge ${{response.status}}`);
                      }}
                      return challenge;
                    }};
                    const finishElevation = async (csrfToken, challenge) => {{
                      const proof = await navigator.credentials.get({{publicKey: options(challenge.public_key)}});
                      const response = await fetch('/api/v1/auth/host-access-token', {{
                        method: 'POST',
                        headers: {{'content-type': 'application/json', 'x-csrf-token': csrfToken}},
                        body: JSON.stringify({{ceremony_id: challenge.ceremony_id, credential: credentialJson(proof)}}),
                      }});
                      return {{status: response.status, body: await response.json(), proof}};
                    }};

                    // A valid assertion cannot complete an elevation challenge from a different
                    // browser session, even when the same administrator owns both sessions.
                    const staleSessionChallenge = await beginElevation(session.csrf_token);
                    const wrongSessionAssertion = await navigator.credentials.get({{
                      publicKey: options(staleSessionChallenge.public_key),
                    }});
                    const replacementLoginResponse = await fetch('/api/v1/auth/login', {{
                      method: 'POST', headers: {{'content-type': 'application/json'}},
                      body: JSON.stringify({{username: 'passkey-test', password}}),
                    }});
                    const replacementSession = await replacementLoginResponse.json();
                    const crossSessionFinish = await fetch('/api/v1/auth/host-access-token', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json', 'x-csrf-token': replacementSession.csrf_token}},
                      body: JSON.stringify({{
                        ceremony_id: staleSessionChallenge.ceremony_id,
                        credential: credentialJson(wrongSessionAssertion),
                      }}),
                    }});
                    if (crossSessionFinish.status !== 401) {{
                      throw new Error(`cross-session elevation was not rejected (${{crossSessionFinish.status}})`);
                    }}

                    const freshChallenge = await beginElevation(replacementSession.csrf_token);
                    const elevated = await finishElevation(replacementSession.csrf_token, freshChallenge);
                    const now = Math.floor(Date.now() / 1000);
                    if (elevated.status !== 200 || typeof elevated.body.token !== 'string' ||
                        !Number.isFinite(elevated.body.expires_at_unix) ||
                        elevated.body.expires_at_unix <= now || elevated.body.expires_at_unix > now + 301) {{
                      throw new Error(`passkey elevation failed (${{elevated.status}})`);
                    }}
                    const replayElevation = await fetch('/api/v1/auth/host-access-token', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json', 'x-csrf-token': replacementSession.csrf_token}},
                      body: JSON.stringify({{
                        ceremony_id: freshChallenge.ceremony_id,
                        credential: credentialJson(elevated.proof),
                      }}),
                    }});
                    if (replayElevation.status !== 401) {{
                      throw new Error(`replayed elevation ceremony was not rejected (${{replayElevation.status}})`);
                    }}

                    // Exercise the actual browser dialog and submit handler, not only the API
                    // endpoints above. Sign in through the real browser form, then open server
                    // settings and request elevation through its visible protected-files control.
                    const uiElevationRequests = [];
                    const realFetch = window.fetch;
                    window.fetch = async (input, init = {{}}) => {{
                      const url = String(input);
                      const response = await realFetch.call(window, input, init);
                      if (url.includes('/api/v1/auth/host-access-token')) {{
                        uiElevationRequests.push({{
                          url,
                          status: response.status,
                          headers: new Headers(init.headers || {{}}),
                          body: typeof init.body === 'string' ? JSON.parse(init.body) : null,
                        }});
                      }}
                      return response;
                    }};
                    document.querySelector('#login-username').value = 'passkey-test';
                    document.querySelector('#login-password').value = password;
                    document.querySelector('#login-form').requestSubmit();
                    for (let attempt = 0; attempt < 100 && document.querySelector('#login-dialog').open; attempt++) {{
                      await new Promise(resolve => setTimeout(resolve, 50));
                    }}
                    if (document.querySelector('#login-dialog').open) {{
                      window.fetch = realFetch;
                      throw new Error('browser sign-in form did not complete');
                    }}
                    document.querySelector('[data-action="settings"]').click();
                    for (let attempt = 0; attempt < 100 && !document.querySelector('.host-access-row button'); attempt++) {{
                      await new Promise(resolve => setTimeout(resolve, 50));
                    }}
                    const unlockButton = document.querySelector('.host-access-row button');
                    if (!unlockButton || unlockButton.textContent !== 'Unlock protected files') {{
                      window.fetch = realFetch;
                      throw new Error('server settings did not render the protected-files unlock control after browser sign-in');
                    }}
                    unlockButton.click();
                    const hostAccessDialog = document.querySelector('#host-access-dialog');
                    const hostAccessForm = document.querySelector('#host-access-form');
                    if (!hostAccessDialog.open || !hostAccessForm.onsubmit) {{
                      window.fetch = realFetch;
                      throw new Error('protected-files unlock control did not open the browser elevation dialog');
                    }}
                    hostAccessForm.elements.password.value = password;
                    hostAccessForm.elements.acknowledged.checked = true;
                    if (!hostAccessForm.checkValidity()) {{
                      window.fetch = realFetch;
                      throw new Error('protected-files unlock form is invalid before submit');
                    }}
                    hostAccessForm.requestSubmit();
                    for (let attempt = 0; attempt < 100 && !sessionStorage.getItem('homekhelper.host-access-token'); attempt++) {{
                      await new Promise(resolve => setTimeout(resolve, 25));
                    }}
                    window.fetch = realFetch;
                    const browserElevationToken = sessionStorage.getItem('homekhelper.host-access-token');
                    const browserElevationExpiry = Number(sessionStorage.getItem('homekhelper.host-access-expiry'));
                    const browserSessionCsrf = sessionStorage.getItem('homekhelper.csrf');
                    if (!browserElevationToken || !Number.isFinite(browserElevationExpiry) ||
                        browserElevationExpiry <= Math.floor(Date.now() / 1000) ||
                        hostAccessDialog.open || uiElevationRequests.length !== 2 ||
                        !uiElevationRequests[0].url.endsWith('/host-access-token/challenge') ||
                        uiElevationRequests[0].status !== 200 ||
                        !browserSessionCsrf ||
                        uiElevationRequests[0].headers.get('x-csrf-token') !== browserSessionCsrf ||
                        uiElevationRequests[0].body.password !== password ||
                        !uiElevationRequests[1].url.endsWith('/host-access-token') ||
                        uiElevationRequests[1].status !== 200 ||
                        uiElevationRequests[1].headers.get('x-csrf-token') !== browserSessionCsrf ||
                        typeof uiElevationRequests[1].body.ceremony_id !== 'string' ||
                        !uiElevationRequests[1].body.ceremony_id) {{
                      throw new Error(`browser-visible password+passkey elevation did not complete correctly: ${{JSON.stringify({{
                        token: Boolean(browserElevationToken), dialogOpen: hostAccessDialog.open,
                        requestStatuses: uiElevationRequests.map(item => item.status),
                        requestPaths: uiElevationRequests.map(item => item.url),
                      }})}}`);
                    }}

                    const logoutBeforeRecovery = await fetch('/api/v1/auth/logout', {{
                      method: 'POST', headers: {{'x-csrf-token': browserSessionCsrf}},
                    }});
                    if (logoutBeforeRecovery.status !== 200) {{
                      throw new Error(`logout before browser recovery ${{logoutBeforeRecovery.status}}`);
                    }}
                    const recoveryButton = document.querySelector('#browser-recovery-open');
                    if (!recoveryButton) throw new Error('browser recovery action did not render');
                    recoveryButton.click();
                    const recoveryDialog = document.querySelector('#browser-recovery-dialog');
                    const recoveryForm = document.querySelector('#browser-recovery-form');
                    if (!recoveryDialog.open || !recoveryForm.onsubmit) {{
                      throw new Error('browser recovery form did not open');
                    }}
                    recoveryForm.elements.username.value = 'passkey-test';
                    recoveryForm.elements.recovery_code.value = {json.dumps(RECOVERY_CODE)};
                    const recoveredPassword = 'passkey test recovered password 123';
                    recoveryForm.elements.new_password.value = recoveredPassword;
                    recoveryForm.elements.password_confirmation.value = recoveredPassword;
                    await recoveryForm.onsubmit({{
                      preventDefault() {{}},
                      currentTarget: recoveryForm,
                    }});
                    if (recoveryDialog.open || !document.querySelector('#login-dialog').open) {{
                      const recoveryError = document.querySelector('#browser-recovery-error').textContent;
                      throw new Error(`browser recovery failed to return to sign-in: ${{recoveryError}}`);
                    }}
                    const loginForm = document.querySelector('#login-form');
                    loginForm.elements.username.value = 'passkey-test';
                    loginForm.elements.password.value = recoveredPassword;
                    await loginForm.onsubmit({{
                      preventDefault() {{}},
                      currentTarget: loginForm,
                    }});
                    const recoveredSession = await fetch('/api/v1/auth/session');
                    if (recoveredSession.status !== 200) {{
                      throw new Error(`sign-in after browser recovery ${{recoveredSession.status}}`);
                    }}
                    return JSON.stringify({{
                      registration: registrationFinish.status,
                      login: loginFinish.status,
                      username: session.subject?.username,
                      crossSessionElevation: crossSessionFinish.status,
                      elevation: elevated.status,
                      elevationReplay: replayElevation.status,
                      browserElevation: uiElevationRequests.map(item => item.status),
                      tokenExpiresAt: elevated.body.expires_at_unix,
                      browserRecovery: recoveryDialog.open === false,
                      recoveryLogin: recoveredSession.status,
                    }});
                }})()""",
            )
        result = json.loads(result_value) if isinstance(result_value, str) else result_value
        if (
            result.get("registration") != 200
            or result.get("login") != 200
            or result.get("username") != "passkey-test"
            or result.get("crossSessionElevation") != 401
            or result.get("elevation") != 200
            or result.get("elevationReplay") != 401
            or result.get("browserElevation") != [200, 200]
            or result.get("browserRecovery") is not True
            or result.get("recoveryLogin") != 200
            or not isinstance(result.get("tokenExpiresAt"), int)
        ):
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
