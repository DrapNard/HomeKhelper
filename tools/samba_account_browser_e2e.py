#!/usr/bin/env python3
"""Exercise the Samba account manager in Chromium against an isolated shares VM."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess

from ui_browser_vm_e2e import (
    BASE_URL,
    USERNAME,
    CHROMIUM,
    connect_browser,
    evaluate,
    navigate_browser,
    start_chromium,
)


def main() -> None:
    password = os.environ["HOMEKHELPER_UI_PASSWORD"]
    account = os.environ.get("HOMEKHELPER_SAMBA_UI_USERNAME", "hk-ui-e2e")
    initial_key = os.environ.get("HOMEKHELPER_SAMBA_UI_SECRET_KEY", "hk-ui-e2e-password")
    rotated_key = os.environ.get(
        "HOMEKHELPER_SAMBA_UI_ROTATED_SECRET_KEY", "hk-ui-e2e-password-next"
    )
    missing_account = os.environ.get(
        "HOMEKHELPER_SAMBA_UI_MISSING_USERNAME", "hk-ui-e2e-missing"
    )

    reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    reservation.bind(("127.0.0.1", 0))
    debug_port = reservation.getsockname()[1]
    reservation.close()

    profile = Path(f"/tmp/homekhelper-samba-ui-{secrets.token_hex(12)}")
    process, browser_stderr = start_chromium(profile, debug_port, BASE_URL, chromium=CHROMIUM)
    devtools = None
    try:
        devtools = connect_browser(
            process,
            debug_port,
            BASE_URL,
            browser_stderr,
            "Samba account Chromium endpoint did not start",
        )
        devtools.command("Page.enable")
        navigate_browser(devtools, process, browser_stderr, BASE_URL)

        result = json.loads(
            evaluate(
                devtools,
                f"""(async () => {{
                    const waitFor = async (predicate, label) => {{
                      const deadline = Date.now() + 10000;
                      while (Date.now() < deadline) {{
                        const value = predicate();
                        if (value) return value;
                        await new Promise(resolve => setTimeout(resolve, 50));
                      }}
                      throw new Error(`timed out waiting for ${{label}}`);
                    }};
                    const login = await fetch('/api/v1/auth/login', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json'}},
                      body: JSON.stringify({{username: {json.dumps(USERNAME)}, password: {json.dumps(password)}}})
                    }});
                    const session = await login.json();
                    if (login.status !== 200 || !session.csrf_token) {{
                      throw new Error(`administrator login returned ${{login.status}}`);
                    }}
                    sessionStorage.setItem('homekhelper.csrf', session.csrf_token);
                    const confirmations = [];
                    window.confirm = message => {{ confirmations.push(message); return true; }};
                    await selectPluginPage('shares.core', 'Shares');
                    const createForm = await waitFor(
                      () => [...document.querySelectorAll('#plugin-page form')]
                        .find(form => form.elements.username && form.elements.password_secret_key),
                      'Samba account creation form',
                    );
                    createForm.elements.username.value = {json.dumps(account)};
                    createForm.elements.password_secret_key.value = {json.dumps(initial_key)};
                    createForm.requestSubmit();
                    const findAccountCard = () => [...document.querySelectorAll('#plugin-page strong')]
                      .find(node => node.textContent.trim() === {json.dumps(account)})
                      ?.closest('article.app-manager-card');
                    let card = await waitFor(findAccountCard, 'new Samba account plan');

                    const provision = [...card.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Create or apply password');
                    if (!provision) throw new Error('Samba password provisioning action is missing');
                    provision.click();
                    await waitFor(
                      () => document.querySelector('#toast')?.textContent.trim() === 'Samba account password applied',
                      'successful SecretStore-backed Samba provisioning',
                    );

                    const missingForm = await waitFor(
                      () => [...document.querySelectorAll('#plugin-page form')]
                        .find(form => form.elements.username && form.elements.password_secret_key),
                      'Samba account plan form for a missing local identity',
                    );
                    missingForm.elements.username.value = {json.dumps(missing_account)};
                    missingForm.elements.password_secret_key.value = {json.dumps(initial_key)};
                    missingForm.requestSubmit();
                    const findMissingAccountCard = () => [...document.querySelectorAll('#plugin-page strong')]
                      .find(node => node.textContent.trim() === {json.dumps(missing_account)})
                      ?.closest('article.app-manager-card');
                    const missingCard = await waitFor(findMissingAccountCard, 'missing-identity Samba account plan');
                    const missingProvision = [...missingCard.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Create or apply password');
                    if (!missingProvision) throw new Error('missing-identity provisioning action is missing');
                    missingProvision.click();
                    const missingIdentityError = await waitFor(
                      () => {{
                        const message = document.querySelector('#toast')?.textContent.trim() || '';
                        return message.includes('does not exist') ? message : null;
                      }},
                      'visible refusal for a missing local Samba identity',
                    );
                    const missingPlanList = await fetch('/api/v1/plugins/shares.core/operations/list_samba_accounts', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json', 'x-csrf-token': session.csrf_token}},
                      body: '{{}}',
                    }});
                    const missingPlans = missingPlanList.ok ? await missingPlanList.json() : [];
                    if (missingPlanList.status !== 200 || !missingPlans.some(plan => plan.username === {json.dumps(missing_account)})) {{
                      throw new Error('failed provisioning discarded the missing-identity account plan');
                    }}
                    const removeMissing = [...missingCard.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Remove Samba login');
                    if (!removeMissing) throw new Error('missing-identity account removal action is missing');
                    removeMissing.click();
                    await waitFor(() => !findMissingAccountCard(), 'missing-identity account plan removal');
                    card = await waitFor(findAccountCard, 'primary Samba account after missing-identity cleanup');

                    const changeReference = [...card.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Change password reference');
                    if (!changeReference) throw new Error('reference edit action is missing');
                    changeReference.click();
                    const rotateForm = card.querySelector('form');
                    if (!rotateForm || rotateForm.hidden) throw new Error('reference edit form did not open');
                    rotateForm.elements.password_secret_key.value = {json.dumps(rotated_key)};
                    rotateForm.requestSubmit();
                    card = await waitFor(
                      () => {{
                        const candidate = findAccountCard();
                        return candidate?.textContent.includes({json.dumps(rotated_key)}) ? candidate : null;
                      }},
                      'updated SecretStore reference',
                    );

                    const disableConfirmation = `Disable ${{{json.dumps(account)}}}'s Samba login? Their local account and files will remain.`;
                    const removeConfirmation = `Remove ${{{json.dumps(account)}}} from Samba? This keeps the local user and files. Its SecretStore key is removed only when no other Samba account plan uses it.`;
                    const disable = [...card.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Disable login');
                    if (!disable) throw new Error('Samba account disable action is missing');
                    disable.click();
                    card = await waitFor(
                      () => {{
                        const candidate = findAccountCard();
                        return candidate && [...candidate.querySelectorAll('button')]
                          .some(button => button.textContent.trim() === 'Enable login') ? candidate : null;
                      }},
                      'disabled Samba login',
                    );
                    const disabledList = await fetch('/api/v1/plugins/shares.core/operations/list_samba_accounts', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json', 'x-csrf-token': session.csrf_token}},
                      body: '{{}}',
                    }});
                    const disabledPlans = disabledList.ok ? await disabledList.json() : [];
                    if (disabledList.status !== 200 || !disabledPlans.some(plan => plan.username === {json.dumps(account)} && plan.enabled === false)) {{
                      throw new Error('disabled account state was not persisted');
                    }}
                    const enable = [...card.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Enable login');
                    enable.click();
                    card = await waitFor(
                      () => {{
                        const candidate = findAccountCard();
                        return candidate && [...candidate.querySelectorAll('button')]
                          .some(button => button.textContent.trim() === 'Disable login') ? candidate : null;
                      }},
                      'enabled Samba login',
                    );
                    const enabledList = await fetch('/api/v1/plugins/shares.core/operations/list_samba_accounts', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json', 'x-csrf-token': session.csrf_token}},
                      body: '{{}}',
                    }});
                    const enabledPlans = enabledList.ok ? await enabledList.json() : [];
                    if (enabledList.status !== 200 || !enabledPlans.some(plan => plan.username === {json.dumps(account)} && plan.enabled === true)) {{
                      throw new Error('enabled account state was not persisted');
                    }}
                    const remove = [...card.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Remove Samba login');
                    if (!remove) throw new Error('Samba account removal action is missing');
                    remove.click();
                    await waitFor(() => !findAccountCard(), 'removed Samba account plan');
                    const listed = await fetch('/api/v1/plugins/shares.core/operations/list_samba_accounts', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json', 'x-csrf-token': session.csrf_token}},
                      body: '{{}}',
                    }});
                    const plans = listed.ok ? await listed.json() : [];
                    return JSON.stringify({{
                      login: login.status,
                      createVisible: true,
                      provisionedViaUi: true,
                      missingIdentityRefusedViaUi: missingIdentityError.includes('does not exist'),
                      failedPlanPreservedThenRemoved: !plans.some(plan => plan.username === {json.dumps(missing_account)}),
                      rotatedReferenceVisible: true,
                      enableDisableConfirmed: confirmations.includes(disableConfirmation),
                      removalConfirmationMatched: confirmations.includes(removeConfirmation),
                      removedFromApi: listed.status === 200 && !plans.some(plan => plan.username === {json.dumps(account)}),
                    }});
                }})()""",
                timeout=30,
            )
        )
        expected = {
            "login": 200,
            "createVisible": True,
            "provisionedViaUi": True,
            "missingIdentityRefusedViaUi": True,
            "failedPlanPreservedThenRemoved": True,
            "rotatedReferenceVisible": True,
            "enableDisableConfirmed": True,
            "removalConfirmationMatched": True,
            "removedFromApi": True,
        }
        if result != expected:
            raise RuntimeError(f"Samba account browser flow failed: {result}")
        print("Samba account browser create, reference rotation, enable/disable and removal passed.")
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
