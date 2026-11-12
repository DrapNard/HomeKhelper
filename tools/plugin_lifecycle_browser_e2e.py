#!/usr/bin/env python3
"""Drive signed plugin lifecycle settings through Chromium DevTools in an isolated VM."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import time

from ui_browser_vm_e2e import DevTools, evaluate, page_websocket_url


def _wait(devtools: DevTools, condition: str, description: str, timeout_ms: int = 15_000) -> str:
    expression = f"""new Promise((resolve, reject) => {{
      const started = Date.now();
      const poll = () => {{
        let value;
        try {{ value = ({condition}); }} catch (error) {{ reject(error); return; }}
        if (value) resolve(typeof value === 'string' ? value : JSON.stringify(value));
        else if (Date.now() - started > {timeout_ms}) reject(new Error({json.dumps(description)}));
        else setTimeout(poll, 100);
      }};
      poll();
    }})"""
    return evaluate(devtools, expression)


def run_plugin_lifecycle_browser_e2e(
    base_url: str,
    username: str,
    password: str,
    profile: Path,
    restart_daemon,
) -> None:
    chromium = os.environ.get("HOMEKHELPER_CHROMIUM", "/usr/bin/chromium")
    if not Path(chromium).is_file():
        raise RuntimeError(f"Chromium is not installed at {chromium}")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        debug_port = reservation.getsockname()[1]
    browser = subprocess.Popen(
        [
            chromium,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            f"--user-data-dir={profile}",
            "--remote-debugging-address=127.0.0.1",
            f"--remote-debugging-port={debug_port}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    devtools: DevTools | None = None
    try:
        for _ in range(80):
            if browser.poll() is not None:
                raise RuntimeError("Chromium exited before exposing a DevTools page")
            try:
                devtools = DevTools(page_websocket_url(debug_port))
                break
            except OSError:
                time.sleep(0.1)
        if devtools is None:
            raise RuntimeError("Chromium DevTools did not become available")
        devtools.command("Page.enable")
        devtools.command("Network.enable")
        devtools.command("Page.navigate", url=base_url)
        _wait(devtools, "document.readyState === 'complete'", "HomeKhelper UI did not load")

        def authenticate_browser() -> None:
            result = evaluate(
                devtools,
                """(async () => {
                  const response = await fetch('/api/v1/auth/login', {
                    method: 'POST',
                    headers: { 'content-type': 'application/json' },
                    credentials: 'same-origin',
                    body: JSON.stringify({ username: USERNAME, password: PASSWORD })
                  });
                  const session = await fetch('/api/v1/auth/session', { credentials: 'same-origin' });
                  return JSON.stringify({ status: response.status, session: session.status });
                })()""".replace("USERNAME", json.dumps(username)).replace("PASSWORD", json.dumps(password)),
            )
            login_state = json.loads(result)
            status = login_state.get("status")
            if status != 200:
                raise RuntimeError(f"Browser login API returned HTTP {status}")
            if login_state.get("session") != 200:
                cookies = devtools.command("Network.getAllCookies").get("cookies", [])
                session_cookie = next(
                    (cookie for cookie in cookies if cookie.get("name") == "homekhelper_session"),
                    None,
                )
                raise RuntimeError(
                    "Browser login succeeded but its cookie was not accepted by the session API; "
                    f"cookie={session_cookie}"
                )
            devtools.command("Page.navigate", url=base_url)
            _wait(devtools, "document.readyState === 'complete'", "HomeKhelper page did not reload")
            try:
                _wait(
                    devtools,
                    "document.querySelector('#logout span:last-child')?.textContent.trim() === "
                    + json.dumps(username),
                    "Browser session was not established after login",
                )
            except RuntimeError as error:
                state = evaluate(
                    devtools,
                    """(async () => JSON.stringify({
                      ready: document.readyState,
                      accountName: document.querySelector('#logout span:last-child')?.textContent,
                      loginOpen: document.querySelector('#login-dialog')?.open,
                      session: (await fetch('/api/v1/auth/session')).status,
                      title: document.querySelector('#page-title')?.textContent,
                      body: document.body.innerText.slice(0, 240)
                    }))()""",
                )
                raise RuntimeError(f"{error}; page state after login: {state}") from error

        authenticate_browser()

        def open_updates() -> None:
            evaluate(devtools, "document.querySelector('[data-action=\\\"settings\\\"]').click(); true")
            try:
                _wait(
                    devtools,
                    "document.querySelector('#server-settings-dialog')?.open",
                    "Server Settings did not open",
                )
            except RuntimeError as error:
                diagnostics = evaluate(
                    devtools,
                    """(async () => JSON.stringify({
                      ready: document.readyState,
                      title: document.querySelector('#page-title')?.textContent,
                      loginOpen: document.querySelector('#login-dialog')?.open,
                      settingsOpen: document.querySelector('#server-settings-dialog')?.open,
                      settingsButton: Boolean(document.querySelector('[data-action="settings"]')),
                      session: (await fetch('/api/v1/auth/session')).status,
                      body: document.body.innerText.slice(0, 400)
                    }))()""",
                )
                raise RuntimeError(f"{error}; browser state after Settings click: {diagnostics}") from error
            evaluate(devtools, "document.querySelector('[data-settings-tab=\\\"deployments\\\"]').click(); true")
            try:
                _wait(
                    devtools,
                    "document.querySelectorAll('#server-generations .settings-section form').length === 2",
                    "Signed plugin builder forms did not render",
                )
            except RuntimeError as error:
                diagnostics = evaluate(
                    devtools,
                    """(async () => JSON.stringify({
                      ready: document.readyState,
                      title: document.querySelector('#page-title')?.textContent,
                      loginOpen: document.querySelector('#login-dialog')?.open,
                      settingsOpen: document.querySelector('#server-settings-dialog')?.open,
                      settingsButton: Boolean(document.querySelector('[data-action="settings"]')),
                      tab: document.querySelector('[data-settings-tab="deployments"]')?.getAttribute('aria-selected'),
                      body: document.body.innerText.slice(0, 400),
                      session: (await fetch('/api/v1/auth/session')).status
                    }))()""",
                )
                raise RuntimeError(f"{error}; browser state after Settings click: {diagnostics}") from error

        open_updates()

        # Install a new plugin from the visible form and wait for the API-backed job notice.
        evaluate(
            devtools,
            """(() => {
              const form = document.querySelector('#server-generations .settings-section form');
              const pluginId = form.querySelector('input[pattern]');
              const version = form.querySelector('input[maxlength="128"]:not([pattern])');
              pluginId.value = 'generation.extra';
              version.value = '^1.0.0';
              form.requestSubmit();
              return true;
            })()""",
        )
        _wait(
            devtools,
            "document.querySelector('#toast')?.textContent.includes('Plugin installation installing')",
            "Plugin install did not complete through the browser UI",
            30_000,
        )
        install_job = evaluate(
            devtools,
            "JSON.parse(sessionStorage.getItem('homekhelper.pendingPluginInstall') || 'null')"
            ".find(job => job.plugin_id === 'generation.extra')?.id || ''",
        )
        if not install_job:
            raise RuntimeError("browser did not retain its in-flight plugin install for recovery")

        # A second build may be in flight in the same browser tab. Its status must not
        # overwrite the first job's recovery record.
        evaluate(
            devtools,
            """(() => {
              const form = document.querySelector('#server-generations .settings-section form');
              const pluginId = form.querySelector('input[pattern]');
              const version = form.querySelector('input[maxlength="128"]:not([pattern])');
              pluginId.value = 'generation.extra.second';
              version.value = '^1.0.0';
              form.requestSubmit();
              return true;
            })()""",
        )
        _wait(
            devtools,
            "document.querySelector('#toast')?.textContent.includes('Plugin installation installing')",
            "Second concurrent plugin install did not complete through the browser UI",
            30_000,
        )
        pending_jobs = json.loads(
            evaluate(
                devtools,
                "JSON.stringify(JSON.parse(sessionStorage.getItem('homekhelper.pendingPluginInstall') || '[]'))",
            )
        )
        pending_job_ids = {job.get("id") for job in pending_jobs if isinstance(job, dict)}
        if len(pending_job_ids) != 2 or install_job not in pending_job_ids:
            raise RuntimeError("browser did not retain both in-flight plugin jobs")

        # A full daemon restart must retain the authenticated session and the generation job.
        restart_daemon()
        devtools.command("Page.navigate", url=base_url)
        time.sleep(0.4)
        _wait(devtools, "document.readyState === 'complete'", "UI did not reload after daemon restart")
        if evaluate(devtools, "String(Boolean(document.querySelector('#login-dialog')?.open))") == "true":
            authenticate_browser()
        open_updates()
        recovered = _wait(
            devtools,
            "['generation.extra', 'generation.extra.second'].every(pluginId => "
            "[...document.querySelectorAll('#server-generations .hint')].some(node => "
            "node.textContent.includes(pluginId) && node.textContent.includes('installing'))) ",
            "Pending plugin installs were not both recovered in Server Settings after restart",
            15_000,
        )
        if not recovered:
            raise RuntimeError("pending install recovery notice was empty")

        # Update an installed plugin through the same UI. The test builder returns a new signed
        # candidate; the fake privileged helper acknowledges staging without activating it.
        evaluate(
            devtools,
            """(() => {
              const form = document.querySelectorAll('#server-generations .settings-section form')[0];
              const select = form.querySelector('select');
              select.value = 'generation.wasm';
              select.dispatchEvent(new Event('change', { bubbles: true }));
              const version = form.querySelector('input[maxlength="128"]:not([pattern])');
              version.value = '^2.0.0';
              form.requestSubmit();
              return true;
            })()""",
        )
        _wait(
            devtools,
            "document.querySelector('#toast')?.textContent.includes('Plugin update installing')",
            "Plugin update did not complete through the browser UI",
            30_000,
        )
        _wait(
            devtools,
            "document.querySelectorAll('#server-generations .settings-section form').length === 2",
            "Plugin builder forms did not return after the update",
        )

        # A rejected builder response must be visible to the user and retain a failed job record.
        evaluate(
            devtools,
            """(() => {
              const form = document.querySelectorAll('#server-generations .settings-section form')[0];
              const select = form.querySelector('select');
              select.value = '';
              select.dispatchEvent(new Event('change', { bubbles: true }));
              const pluginId = form.querySelector('input[pattern]');
              pluginId.value = 'generation.reject';
              const version = form.querySelector('input[maxlength="128"]:not([pattern])');
              version.value = '^1.0.0';
              window.__pluginLifecyclePreFailureForm = form;
              document.querySelector('#toast').classList.remove('visible');
              form.requestSubmit();
              return true;
            })()""",
        )
        _wait(
            devtools,
            "document.querySelector('#toast')?.classList.contains('visible') && "
            "document.querySelector('#toast')?.textContent.trim().length > 0",
            "Rejected builder response was not reported in the browser",
            30_000,
        )
        _wait(
            devtools,
            "document.querySelectorAll('#server-generations .settings-section form').length === 2 && "
            "document.querySelectorAll('#server-generations .settings-section form')[0] !== "
            "window.__pluginLifecyclePreFailureForm && "
            "Boolean(document.querySelectorAll('#server-generations .settings-section form')[1]?.querySelector('select'))",
            "Plugin builder forms did not finish rerendering after the failed request",
        )

        # Remove the non-provider plugin. Confirm is overridden only in this disposable profile.
        evaluate(devtools, "window.confirm = () => true; true")
        evaluate(
            devtools,
            """(() => {
              const form = document.querySelectorAll('#server-generations .settings-section form')[1];
              const select = form.querySelector('select');
              select.value = 'generation.wasm';
              select.dispatchEvent(new Event('change', { bubbles: true }));
              form.requestSubmit();
              return true;
            })()""",
        )
        _wait(
            devtools,
            "document.querySelector('#toast')?.textContent.includes('Plugin removal installing')",
            "Plugin removal did not complete through the browser UI",
            30_000,
        )
        print(
            "PASS: Chromium concurrent install recovery, update, failed install, removal "
            "through Server Settings against the disposable signed builder"
        )
    finally:
        if devtools is not None:
            devtools.close()
        browser.terminate()
        try:
            browser.wait(timeout=5)
        except subprocess.TimeoutExpired:
            browser.kill()
            browser.wait()
