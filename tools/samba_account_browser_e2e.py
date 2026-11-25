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
import tempfile
import time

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
    initial_password = os.environ["HOMEKHELPER_SAMBA_UI_PASSWORD"]
    rotated_password = os.environ["HOMEKHELPER_SAMBA_UI_ROTATED_PASSWORD"]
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
        initial_login = json.loads(
            evaluate(
                devtools,
                f"""(async () => {{
                    const response = await fetch('/api/v1/auth/login', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json'}},
                      body: JSON.stringify({{username: {json.dumps(USERNAME)}, password: {json.dumps(password)}}})
                    }});
                    return JSON.stringify({{status: response.status}});
                }})()""",
            )
        )
        if initial_login.get("status") != 200:
            raise RuntimeError(f"administrator browser login returned HTTP {initial_login.get('status')}")
        # The app loads its plugin inventory during initialize(). Reload after establishing the
        # cookie so the browser opens the installed Shares tool from the authenticated shell.
        navigate_browser(devtools, process, browser_stderr, BASE_URL)

        browser_script = f"""(async () => {{ try {{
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
                    const home = [...document.querySelectorAll('#nav button')]
                      .find(button => button.getAttribute('aria-label') === 'Home');
                    if (!home) throw new Error('Home navigation button is missing');
                    home.click();
                    const sharesCard = await waitFor(
                      () => [...document.querySelectorAll('#plugin-tools .plugin-tool-card')]
                        .find(card => card.querySelector('h3')?.textContent.trim() === 'Shares'),
                      'installed Shares tool card',
                    );
                    const categoryPanel = sharesCard.closest('[role="tabpanel"]');
                    const categoryTab = categoryPanel
                      ? document.getElementById(categoryPanel.getAttribute('aria-labelledby'))
                      : null;
                    if (!categoryTab) throw new Error('Shares category tab is missing');
                    categoryTab.click();
                    const openShares = [...sharesCard.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Open tool');
                    if (!openShares) throw new Error('Shares tool action is missing');
                    openShares.click();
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

                    const sharesResponse = await fetch('/api/v1/plugins/shares.core/operations/list', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json', 'x-csrf-token': session.csrf_token}},
                      body: '{{}}',
                    }});
                    const shares = sharesResponse.ok ? await sharesResponse.json() : [];
                    const smbShare = shares.find(share => share.id === 'integration-smb-e2e');
                    if (sharesResponse.status !== 200 || !smbShare) throw new Error('live Samba E2E share is missing');
                    smbShare.allowed_users = [...new Set([...(smbShare.allowed_users || []), {json.dumps(account)}])];
                    const authorizeResponse = await fetch('/api/v1/plugins/shares.core/operations/upsert', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json', 'x-csrf-token': session.csrf_token}},
                      body: JSON.stringify(smbShare),
                    }});
                    if (authorizeResponse.status !== 200) throw new Error('could not authorize UI-created Samba account on the live share');
                    window.__homekhelperSambaStage = 'provisioned';
                    await new Promise(resolve => {{ window.__homekhelperSambaContinue = resolve; }});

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
                    window.__homekhelperSambaStage = 'rotated';
                    await new Promise(resolve => {{ window.__homekhelperSambaContinue = resolve; }});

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
                    window.__homekhelperSambaStage = 'disabled';
                    await new Promise(resolve => {{ window.__homekhelperSambaContinue = resolve; }});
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
                    window.__homekhelperSambaStage = 'enabled';
                    await new Promise(resolve => {{ window.__homekhelperSambaContinue = resolve; }});

                    const removeWhileAuthorized = [...card.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Remove Samba login');
                    if (!removeWhileAuthorized) throw new Error('Samba account removal action is missing');
                    removeWhileAuthorized.click();
                    const referencedRemovalError = await waitFor(
                      () => {{
                        const message = document.querySelector('#toast')?.textContent.trim() || '';
                        return message.toLowerCase().includes('still authorized') ? message : null;
                      }},
                      'refusal to remove an account still allowed by a share',
                    );
                    const referencedPlansResponse = await fetch('/api/v1/plugins/shares.core/operations/list_samba_accounts', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json', 'x-csrf-token': session.csrf_token}},
                      body: '{{}}',
                    }});
                    const referencedPlans = referencedPlansResponse.ok ? await referencedPlansResponse.json() : [];
                    if (referencedPlansResponse.status !== 200 || !referencedPlans.some(plan => plan.username === {json.dumps(account)})) {{
                      throw new Error('refused removal discarded the Samba account plan');
                    }}
                    window.__homekhelperSambaStage = 'removalBlocked';
                    await new Promise(resolve => {{ window.__homekhelperSambaContinue = resolve; }});

                    smbShare.allowed_users = (smbShare.allowed_users || []).filter(user => user !== {json.dumps(account)});
                    const deauthorizeResponse = await fetch('/api/v1/plugins/shares.core/operations/upsert', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json', 'x-csrf-token': session.csrf_token}},
                      body: JSON.stringify(smbShare),
                    }});
                    if (deauthorizeResponse.status !== 200) throw new Error('could not remove UI-created Samba account from the live share');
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
                    window.__homekhelperSambaResult = JSON.stringify({{
                      login: login.status,
                      createVisible: true,
                      provisionedViaUi: true,
                      missingIdentityRefusedViaUi: missingIdentityError.includes('does not exist'),
                      failedPlanPreservedThenRemoved: !plans.some(plan => plan.username === {json.dumps(missing_account)}),
                      rotatedReferenceVisible: true,
                      enableDisableConfirmed: confirmations.includes(disableConfirmation),
                      referencedRemovalBlockedViaUi: referencedRemovalError.toLowerCase().includes('still authorized'),
                      removalConfirmationMatched: confirmations.includes(removeConfirmation),
                      removedFromApi: listed.status === 200 && !plans.some(plan => plan.username === {json.dumps(account)}),
                    }});
                    return window.__homekhelperSambaResult;
                }} catch (error) {{
                    window.__homekhelperSambaError = String(error?.stack || error);
                    throw error;
                }} }})()"""
        # Launch the browser flow without awaiting its Promise so the Python controller can test
        # the actual SMB protocol at each point where the UI changes passdb state.
        launch_result = devtools.command(
            "Runtime.evaluate",
            expression=browser_script,
            awaitPromise=False,
            returnByValue=False,
        )
        if "exceptionDetails" in launch_result:
            raise RuntimeError("Samba account browser flow could not start")

        def smb_login(candidate_password: str, *, succeeds: bool, label: str) -> None:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as auth_file:
                os.chmod(auth_file.name, 0o600)
                auth_file.write(
                    f"username = {account}\npassword = {candidate_password}\ndomain = WORKGROUP\n"
                )
                auth_file.flush()
                result = subprocess.run(
                    [
                        "/usr/bin/smbclient",
                        "//127.0.0.1/Integration SMB E2E",
                        "-m",
                        "SMB3",
                        "-A",
                        auth_file.name,
                        "-c",
                        "ls",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                    timeout=10,
                )
            if (result.returncode == 0) != succeeds:
                expectation = "accepted" if succeeds else "rejected"
                raise RuntimeError(f"live SMB {label} credential was not {expectation}")

        def wait_for_stage(stage: str) -> None:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                error = json.loads(
                    evaluate(devtools, "JSON.stringify(window.__homekhelperSambaError || '')")
                )
                if error:
                    raise RuntimeError(f"browser flow failed before {stage}: {error}")
                current = json.loads(
                    evaluate(devtools, "JSON.stringify(window.__homekhelperSambaStage || '')")
                )
                if current == stage:
                    return
                time.sleep(0.05)
            raise RuntimeError(f"browser flow did not reach the {stage} stage")

        def continue_browser() -> None:
            evaluate(devtools, "window.__homekhelperSambaContinue?.(); 'continued'")

        wait_for_stage("provisioned")
        smb_login(initial_password, succeeds=True, label="initial")
        continue_browser()
        wait_for_stage("rotated")
        smb_login(initial_password, succeeds=False, label="old after rotation")
        smb_login(rotated_password, succeeds=True, label="rotated")
        continue_browser()
        wait_for_stage("disabled")
        smb_login(rotated_password, succeeds=False, label="disabled")
        continue_browser()
        wait_for_stage("enabled")
        smb_login(rotated_password, succeeds=True, label="re-enabled")
        continue_browser()
        wait_for_stage("removalBlocked")
        smb_login(rotated_password, succeeds=True, label="still authorized after refused removal")
        continue_browser()
        deadline = time.monotonic() + 15
        result_value = None
        while time.monotonic() < deadline:
            error = json.loads(
                evaluate(devtools, "JSON.stringify(window.__homekhelperSambaError || '')")
            )
            if error:
                raise RuntimeError(f"browser flow failed during final cleanup: {error}")
            serialized = json.loads(
                evaluate(devtools, "JSON.stringify(window.__homekhelperSambaResult || '')")
            )
            if serialized:
                result_value = serialized
                break
            time.sleep(0.05)
        if result_value is None:
            raise RuntimeError("browser flow did not finish after live SMB checks")
        result = json.loads(result_value)
        expected = {
            "login": 200,
            "createVisible": True,
            "provisionedViaUi": True,
            "missingIdentityRefusedViaUi": True,
            "failedPlanPreservedThenRemoved": True,
            "rotatedReferenceVisible": True,
            "enableDisableConfirmed": True,
            "referencedRemovalBlockedViaUi": True,
            "removalConfirmationMatched": True,
            "removedFromApi": True,
        }
        if result != expected:
            raise RuntimeError(f"Samba account browser flow failed: {result}")
        print(
            "Samba account browser create, live SMB authentication, rotation, enable/disable "
            "and removal passed."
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


if __name__ == "__main__":
    main()
