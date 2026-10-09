#!/usr/bin/env python3
"""Run an authenticated browser XHR smoke test inside a disposable VM."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import struct
import subprocess
import time
import urllib.request


BASE_URL = os.environ.get("HOMEKHELPER_UI_BASE_URL", "http://127.0.0.1:9080")
USERNAME = os.environ.get("HOMEKHELPER_UI_USERNAME", "integration-admin")
CHROMIUM = os.environ.get("HOMEKHELPER_CHROMIUM", "/usr/bin/chromium")
DEBUG_PORT = int(os.environ.get("HOMEKHELPER_UI_DEBUG_PORT", "0"))
CONTAINER_IMAGE = os.environ.get("HOMEKHELPER_UI_CONTAINER_IMAGE")
CONTAINER_RUNTIME = os.environ.get("HOMEKHELPER_UI_CONTAINER_RUNTIME", "docker")

if CONTAINER_RUNTIME not in {"docker", "podman", "apple_container"}:
    raise RuntimeError("container UI test runtime must be docker, podman, or apple_container")


class DevTools:
    def __init__(self, websocket_url: str) -> None:
        _, _, authority_and_path = websocket_url.partition("ws://")
        authority, _, path = authority_and_path.partition("/")
        host, port = authority.rsplit(":", 1)
        self.socket = socket.create_connection((host, int(port)), timeout=5)
        # A typed runtime action may wait for a bounded privileged-helper call. Keep the initial
        # connection quick, but allow the browser evaluation to observe that normal operation.
        self.socket.settimeout(35)
        nonce = base64.b64encode(secrets.token_bytes(16)).decode()
        request = (
            f"GET /{path} HTTP/1.1\r\nHost: {authority}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {nonce}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
        self.socket.sendall(request)
        response = self.socket.recv(4096)
        expected = base64.b64encode(
            hashlib.sha1((nonce + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        if b" 101 " not in response or f"Sec-WebSocket-Accept: {expected}".encode() not in response:
            raise RuntimeError("DevTools WebSocket handshake failed")
        self.sequence = 0

    def _receive(self) -> dict:
        header = self.socket.recv(2)
        if len(header) != 2:
            raise RuntimeError("DevTools closed the WebSocket")
        _, length = struct.unpack("!BB", header)
        length &= 0x7F
        if length == 126:
            length = struct.unpack("!H", self.socket.recv(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self.socket.recv(8))[0]
        chunks = bytearray()
        while len(chunks) < length:
            chunk = self.socket.recv(length - len(chunks))
            if not chunk:
                raise RuntimeError("DevTools closed the WebSocket")
            chunks.extend(chunk)
        return json.loads(chunks)

    def command(self, method: str, **params: object) -> dict:
        self.sequence += 1
        identifier = self.sequence
        message = json.dumps({"id": identifier, "method": method, "params": params}).encode()
        mask = secrets.token_bytes(4)
        length = len(message)
        if length < 126:
            frame = bytes([0x81, 0x80 | length])
        elif length <= 0xFFFF:
            frame = bytes([0x81, 0x80 | 126]) + struct.pack("!H", length)
        else:
            frame = bytes([0x81, 0x80 | 127]) + struct.pack("!Q", length)
        masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(message))
        self.socket.sendall(frame + mask + masked)
        while True:
            response = self._receive()
            if response.get("id") == identifier:
                if "error" in response:
                    raise RuntimeError(f"DevTools {method} failed: {response['error']}")
                return response["result"]

    def close(self) -> None:
        self.socket.close()


def page_websocket_url(port: int) -> str:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=1) as response:
        pages = json.load(response)
    for page in pages:
        if page.get("type") == "page":
            return page["webSocketDebuggerUrl"]
    raise RuntimeError("Chromium did not expose a page target")


def evaluate(devtools: DevTools, expression: str) -> str:
    result = devtools.command(
        "Runtime.evaluate",
        expression=expression,
        awaitPromise=True,
        returnByValue=True,
    )
    if "exceptionDetails" in result:
        details = result["exceptionDetails"]
        exception = details.get("exception", {})
        if isinstance(exception, dict):
            description = exception.get("description") or exception.get("value")
            if isinstance(description, str) and description:
                raise RuntimeError(description)
        raise RuntimeError(details.get("text", "browser JavaScript failed"))
    detail = result["result"]
    if detail.get("subtype") == "error":
        raise RuntimeError(detail.get("description", "browser JavaScript failed"))
    return detail.get("value", "")


def verify_restricted_apps_workspace(password: str) -> None:
    """Open a second, clean browser profile as the account configured by the admin UI.

    This deliberately does not reuse the administrator's cookie.  It proves the UI quick-access
    path grants the Apps workspace *and* exposes only the specifically allowed launcher.
    """
    profile = Path(f"/tmp/homekhelper-ui-browser-restricted-{secrets.token_hex(12)}")
    reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    reservation.bind(("127.0.0.1", DEBUG_PORT))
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
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    devtools: DevTools | None = None
    try:
        for _ in range(50):
            try:
                devtools = DevTools(page_websocket_url(debug_port))
                break
            except (OSError, urllib.error.URLError):
                time.sleep(0.1)
        if devtools is None:
            raise RuntimeError("restricted-user Chromium DevTools endpoint did not start")
        # Headless Chromium may initially expose chrome://newtab even when the URL was supplied
        # on its command line. Navigate explicitly before issuing relative API requests.
        devtools.command("Page.enable")
        devtools.command("Page.navigate", url=BASE_URL)
        time.sleep(0.5)
        login = json.loads(
            evaluate(
                devtools,
                f"""(async () => {{
                    const response = await fetch('/api/v1/auth/login', {{
                      method: 'POST', headers: {{'content-type': 'application/json'}},
                      body: JSON.stringify({{username: 'browser-e2e-user', password: {json.dumps(password)}}})
                    }});
                    return JSON.stringify({{status: response.status, session: await response.json()}});
                }})()""",
            )
        )
        if login["status"] != 200 or not login["session"].get("csrf_token"):
            raise RuntimeError("restricted user could not establish a browser session")
        csrf_token = login["session"]["csrf_token"]
        devtools.command("Page.navigate", url=BASE_URL)
        time.sleep(0.8)
        evaluate(
            devtools,
            f"sessionStorage.setItem('__homekhelperTestCsrf', {json.dumps(csrf_token)})",
        )
        result = json.loads(
            evaluate(
                devtools,
                """(async () => {
                    const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                    for (let attempt = 0; attempt < 40; attempt += 1) {
                      const names = [...document.querySelectorAll('#apps .app-name')]
                        .map(node => node.textContent.trim());
                      if (names.includes('Browser E2E Access')) break;
                      await delay(50);
                    }
                    const listed = await fetch('/api/v1/plugins/apps.core/operations/list', {
                      method: 'POST', headers: {'content-type': 'application/json', 'x-csrf-token': sessionStorage.getItem('__homekhelperTestCsrf')}, body: '{}'
                    });
                    const apps = listed.ok ? await listed.json() : [];
                    const users = await fetch('/api/v1/users');
                    const mutation = await fetch('/api/v1/plugins/apps.core/operations/upsert', {
                      method: 'POST', headers: {'content-type': 'application/json', 'x-csrf-token': sessionStorage.getItem('__homekhelperTestCsrf')},
                      body: JSON.stringify({id: 'browser-e2e-access', name: 'Attempted mutation', url: 'https://example.invalid', enabled: true})
                    });
                    const names = [...document.querySelectorAll('#apps .app-name')]
                      .map(node => node.textContent.trim());
                    return JSON.stringify({
                      listed: listed.status,
                      visible: apps.map(app => app.id),
                      cards: names,
                      users: users.status,
                      mutation: mutation.status,
                      addHidden: document.querySelector('[data-action="add-app"]').hidden
                    });
                })()""",
            )
        )
        expected = {
            "listed": 200,
            "visible": ["browser-e2e-access"],
            "cards": ["Browser E2E Access"],
            "users": 403,
            "mutation": 403,
            "addHidden": True,
        }
        if result != expected:
            raise RuntimeError(f"restricted Apps workspace flow failed: {result}")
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
    password = os.environ["HOMEKHELPER_UI_PASSWORD"]
    profile = Path(f"/tmp/homekhelper-ui-browser-{secrets.token_hex(12)}")
    reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    reservation.bind(("127.0.0.1", DEBUG_PORT))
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
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    devtools: DevTools | None = None
    try:
        for _ in range(50):
            try:
                devtools = DevTools(page_websocket_url(debug_port))
                break
            except (OSError, urllib.error.URLError):
                time.sleep(0.1)
        if devtools is None:
            raise RuntimeError("Chromium DevTools endpoint did not start")
        devtools.command("Page.enable")
        time.sleep(0.5)
        result = json.loads(
            evaluate(
                devtools,
                f"""(async () => {{
                    const login = await fetch('/api/v1/auth/login', {{
                      method: 'POST',
                      headers: {{'content-type': 'application/json'}},
                      body: JSON.stringify({{username: {json.dumps(USERNAME)}, password: {json.dumps(password)}}})
                    }});
                    const session = await login.json();
                    const urls = ['/api/v1/performance', '/api/v1/plugins', '/api/v1/ui/contributions'];
                    const statuses = await Promise.all(urls.map(async url => [url, (await fetch(url)).status]));
                    await new Promise(resolve => setTimeout(resolve, 500));
                    return JSON.stringify({{login: login.status, csrf: Boolean(session.csrf_token), statuses, body: document.body.innerText}});
                }})()""",
            )
        )
        if result["login"] != 200 or not result["csrf"]:
            raise RuntimeError("browser login did not establish a CSRF-bound session")
        failures = [item for item in result["statuses"] if item[1] != 200]
        if failures:
            raise RuntimeError(f"authenticated browser XHR failed: {failures}")
        if not result["body"].strip():
            raise RuntimeError("browser rendered an empty HomeKhelper page")
        devtools.command("Page.navigate", url=BASE_URL)
        time.sleep(1)
        # Exercise the compact navigation rather than merely checking its CSS.  The mobile bar
        # intentionally omits global controls, so every omitted action must remain reachable
        # through More/command palette with a keyboard-operable customization tablist.
        devtools.command(
            "Emulation.setDeviceMetricsOverride",
            width=390,
            height=844,
            deviceScaleFactor=1,
            mobile=True,
        )
        mobile_accessibility = json.loads(
            evaluate(
                devtools,
                """(async () => {
                    const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                    // Device metrics changes are asynchronous in headless Chromium. Wait for
                    // the media query/layout pass before asserting the touch navigation rather
                    // than reading the preceding desktop layout.
                    await delay(180);
                    for (let attempt = 0; attempt < 30 && !document.querySelector('#nav button'); attempt += 1) {
                      await delay(50);
                    }
                    const more = document.querySelector('#mobile-more');
                    const controls = document.querySelector('.sidebar-global-controls');
                    const skip = document.querySelector('.skip-link');
                    const mobileBar = more && getComputedStyle(more).display !== 'none'
                      && getComputedStyle(controls).display === 'none'
                      && more.getBoundingClientRect().height >= 44;
                    more.click();
                    await delay(80);
                    const palette = document.querySelector('#command-dialog');
                    const labels = [...document.querySelectorAll('#command-results [role="option"]')]
                      .map(option => option.textContent);
                    const query = document.querySelector('#command-query');
                    const paletteAccessible = palette.open
                      && query.getAttribute('aria-activedescendant')
                      && labels.some(label => label.includes('Customize'))
                      && labels.some(label => label.includes('Account'));
                    palette.close();
                    document.querySelector('[data-action="customize"]').click();
                    const layout = document.querySelector('[data-customize-tab="layout"]');
                    layout.focus();
                    layout.dispatchEvent(new KeyboardEvent('keydown', {key: 'ArrowRight', bubbles: true}));
                    const theme = document.querySelector('[data-customize-tab="theme"]');
                    const tabKeyboard = theme.getAttribute('aria-selected') === 'true'
                      && document.activeElement === theme
                      && !document.querySelector('#customize-theme-panel').hidden;
                    document.querySelector('#customize-dialog').close();
                    return JSON.stringify({
                      mobileBar,
                      paletteAccessible,
                      tabKeyboard,
                      skipTarget: skip?.getAttribute('href'),
                    });
                })()""",
            )
        )
        devtools.command("Emulation.clearDeviceMetricsOverride")
        expected_mobile_accessibility = {
            "mobileBar": True,
            "paletteAccessible": True,
            "tabKeyboard": True,
            "skipTarget": "#main-content",
        }
        if mobile_accessibility != expected_mobile_accessibility:
            raise RuntimeError(f"mobile accessibility flow failed: {mobile_accessibility}")
        interaction = json.loads(
            evaluate(
                devtools,
                """(async () => {
                    const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                    const waitFor = async (predicate, description, timeout = 5000) => {
                      const deadline = Date.now() + timeout;
                      while (Date.now() < deadline) {
                        if (predicate()) return;
                        await delay(50);
                      }
                      throw new Error(`${description} did not render in time`);
                    };
                    const theme = document.querySelector('[data-action="theme"]');
                    const previousTheme = document.documentElement.dataset.theme;
                    theme.click();
                    await delay(350);
                    const themeToggled = document.documentElement.dataset.theme !== previousTheme;
                    document.querySelector('[data-action="customize"]').click();
                    const customize = document.querySelector('#customize-dialog');
                    const files = [...document.querySelectorAll('#nav-settings label')]
                      .find(label => label.textContent.includes('Files'))?.querySelector('input');
                    if (!files) throw new Error('Customize dialog did not render the Files preference');
                    files.checked = false;
                    files.dispatchEvent(new Event('change', {bubbles: true}));
                    await delay(350);
                    const preferences = await (await fetch('/api/v1/ui/preferences')).json();
                    customize.close();
                    document.querySelector('[data-action="settings"]').click();
                    await delay(350);
                    const settings = document.querySelector('#server-settings-dialog');
                    const settingsLoaded = settings.open && document.querySelector('#server-settings').textContent.includes('Platform');
                    const settingsTab = name => document.querySelector(`[data-settings-tab="${name}"]`);
                    settingsTab('apps').click();
                    const appsSettingsLoaded = !document.querySelector('#settings-apps').hidden
                      && document.querySelector('#server-apps').textContent.includes('Application administration');
                    settingsTab('network').click();
                    const networkSettingsLoaded = !document.querySelector('#settings-network').hidden
                      && document.querySelector('#server-network').textContent.includes('Network and node providers');
                    settingsTab('users').click();
                    const button = (root, text) => [...root.querySelectorAll('button')]
                      .find(candidate => candidate.textContent.trim() === text);
                    button(document.querySelector('#server-groups'), '+ Create group').click();
                    const groupForm = document.querySelector('#create-group-form');
                    groupForm.elements.name.value = 'browser-e2e-group';
                    groupForm.elements.display_name.value = 'Browser E2E Group';
                    groupForm.requestSubmit();
                    await waitFor(
                      () => [...document.querySelectorAll('#server-groups .setting-row')]
                        .some(row => row.textContent.includes('browser-e2e-group')),
                      'Created group',
                    );
                    button(document.querySelector('#server-users'), '+ Create user').click();
                    const userForm = document.querySelector('#create-user-form');
                    userForm.elements.username.value = 'browser-e2e-user';
                    userForm.elements.display_name.value = 'Browser E2E User';
                    userForm.elements.password.value = 'browser e2e secure password';
                    userForm.requestSubmit();
                    await waitFor(
                      () => [...document.querySelectorAll('#server-users .setting-row')]
                        .some(row => row.textContent.includes('browser-e2e-user')),
                      'Created user',
                    );
                    const resetPassword = [...document.querySelectorAll('#server-users .setting-row')]
                      .find(row => row.textContent.includes('browser-e2e-user'))
                      ?.querySelectorAll('button');
                    const resetPasswordButton = resetPassword && [...resetPassword]
                      .find(button => button.textContent.trim() === 'Reset password');
                    if (!resetPasswordButton) {
                      throw new Error('User password reset action did not render');
                    }
                    resetPasswordButton.click();
                    const passwordForm = document.querySelector('#reset-user-password-form');
                    passwordForm.elements.password.value = 'browser e2e reset password';
                    passwordForm.requestSubmit();
                    await delay(350);
                    const resetPasswordResult = await fetch('/api/v1/auth/login', {
                      method: 'POST', credentials: 'omit', headers: {'content-type': 'application/json'},
                      body: JSON.stringify({username: 'browser-e2e-user', password: 'browser e2e reset password'})
                    });
                    settingsTab('groups').click();
                    const groupRow = [...document.querySelectorAll('#server-groups .setting-row')]
                      .find(row => row.textContent.includes('browser-e2e-group'));
                    const manageMembers = groupRow && [...groupRow.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Members');
                    if (!manageMembers) throw new Error('Group members action did not render');
                    manageMembers.click();
                    const membershipEditor = document.querySelector('#manage-group-members-dialog');
                    const groupUser = membershipEditor.querySelector('input[name="browser-e2e-user"]');
                    if (!membershipEditor.open || !groupUser) throw new Error('Group membership editor did not render');
                    groupUser.checked = true;
                    document.querySelector('#manage-group-members-form').requestSubmit();
                    await delay(350);
                    const membershipSaved = (await fetch('/api/v1/users').then(response => response.json()))
                      .some(user => user.username === 'browser-e2e-user' && user.groups.includes('browser-e2e-group'));
                    const csrf = sessionStorage.getItem('homekhelper.csrf');
                    const request = (url, options = {}) => fetch(url, {
                      ...options, credentials: 'same-origin',
                      headers: {'x-csrf-token': csrf, ...(options.headers || {})}
                    });
                    const accessAppSaved = await request('/api/v1/plugins/apps.core/operations/upsert', {
                      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({
                        id: 'browser-e2e-access', name: 'Browser E2E Access',
                        url: 'https://access.example.invalid', embed_url: null, icon: null, enabled: true
                      })
                    });
                    // `app.js` is an ES module, so its internal refresh function is not a
                    // DevTools global. Exercise the visible control instead, exactly as an
                    // administrator would after adding a launcher.
                    document.querySelector('#refresh').click();
                    await delay(350);
                    // Server Settings snapshots its quick-access inventory when opened. Reopen
                    // it after creating the launcher so this is the same deliberate refresh an
                    // administrator uses before assigning a new app's visibility rule.
                    settings.close();
                    document.querySelector('[data-action="settings"]').click();
                    await waitFor(
                      () => document.querySelector('#server-acl .access-card'),
                      'Apps quick access',
                    );
                    settingsTab('access').click();
                    const accessCard = [...document.querySelectorAll('#server-acl .access-card')]
                      .find(card => card.querySelector('h3')?.textContent === 'Apps');
                    const subject = accessCard?.closest('#server-acl').querySelector('.access-subject');
                    const resource = accessCard?.querySelector('select');
                    if (!accessCard || !subject || !resource) throw new Error('Apps quick access did not render');
                    subject.value = 'user:browser-e2e-user';
                    resource.value = [...resource.options]
                      .find(option => JSON.parse(option.value).resource === 'app:browser-e2e-access')?.value;
                    const allow = [...accessCard.querySelectorAll('button')]
                      .find(candidate => candidate.textContent.trim() === 'Allow');
                    if (!resource.value || !allow) throw new Error('Apps quick-access allow action did not render');
                    allow.click();
                    const ruleForm = document.querySelector('#create-acl-rule-form');
                    if (ruleForm.elements.resource.value !== 'app:browser-e2e-access'
                      || ruleForm.dataset.ensureAppsWorkspace !== 'true') {
                      throw new Error('Apps quick access did not prepare the listing prerequisite');
                    }
                    ruleForm.requestSubmit();
                    let appsWorkspaceRuleSaved = false;
                    for (let attempt = 0; attempt < 40; attempt += 1) {
                      const currentRules = await fetch('/api/v1/policy/rules').then(response => response.json());
                      appsWorkspaceRuleSaved = currentRules.some(rule => rule.resource === 'plugin:apps.core'
                        && rule.action === 'plugin.view' && rule.subject?.user === 'browser-e2e-user');
                      if (appsWorkspaceRuleSaved) break;
                      await delay(50);
                    }
                    if (!appsWorkspaceRuleSaved) throw new Error('Apps workspace access rule was not saved');
                    const [users, groups, rules] = await Promise.all([
                      fetch('/api/v1/users').then(response => response.json()),
                      fetch('/api/v1/groups').then(response => response.json()),
                      fetch('/api/v1/policy/rules').then(response => response.json()),
                    ]);
                    const adminFlow = appsSettingsLoaded && networkSettingsLoaded && resetPasswordResult.status === 200 && membershipSaved
                      && users.some(user => user.username === 'browser-e2e-user')
                      && groups.some(group => group.name === 'browser-e2e-group')
                      && accessAppSaved.status === 200
                      && rules.some(rule => rule.resource === 'app:browser-e2e-access'
                        && rule.action === 'app.view' && rule.subject?.user === 'browser-e2e-user')
                      && rules.some(rule => rule.resource === 'plugin:apps.core'
                        && rule.action === 'plugin.view' && rule.subject?.user === 'browser-e2e-user');
                    settings.close();
                    document.querySelector('[data-action="add-app"]').click();
                    const form = document.querySelector('#add-app-form');
                    form.elements.id.value = 'browser-e2e';
                    form.elements.name.value = 'Browser E2E';
                    form.elements.url.value = 'https://example.invalid';
                    form.elements.embed_url.value = 'https://example.invalid/embed';
                    form.requestSubmit();
                    await delay(600);
                    const appVisible = [...document.querySelectorAll('#apps .app-name')]
                      .some(element => element.textContent === 'Browser E2E');
                    const embed = [...document.querySelectorAll('#apps button')]
                      .find(button => button.textContent.trim() === 'Embed');
                    if (!embed) throw new Error('Embedded application action did not render');
                    embed.click();
                    await delay(100);
                    const embedDialog = document.querySelector('#embed-app-dialog');
                    const embedded = embedDialog.open
                      && document.querySelector('#embed-app-frame').src === 'https://example.invalid/embed';
                    embedDialog.close();
                    await delay(50);
                    const embeddedFrame = document.querySelector('#embed-app-frame');
                    const embedCleared = embeddedFrame.getAttribute('src') === 'about:blank';
                    const removed = await fetch('/api/v1/plugins/apps.core/operations/remove', {
                      method: 'POST', credentials: 'same-origin',
                      headers: {'content-type': 'application/json', 'x-csrf-token': csrf},
                      body: JSON.stringify({id: 'browser-e2e'})
                    });
                    const catalogEntry = {
                      manifest_version: 1,
                      id: 'browser-e2e-catalog',
                      name: 'Browser E2E Catalog',
                      runtime: 'docker',
                      description: 'Disposable browser UI catalog entry',
                      package: {
                        format_version: 1,
                        image: 'docker.io/library/busybox@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                        deployment: {ports: [], volumes: [], networks: [], secret_environment: [], requested_capabilities: [], privileged_access: [], launcher: null}
                      }
                    };
                    const catalogSaved = await request('/api/v1/plugins/apps.core/operations/upsert_catalog', {
                      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(catalogEntry)
                    });
                    const stackAppSaved = await request('/api/v1/plugins/apps.core/operations/upsert', {
                      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({
                        id: 'browser-e2e-catalog', name: 'Browser E2E Catalog', url: 'https://example.test/',
                        embed_url: null, icon: null, enabled: true
                      })
                    });
                    const stackSaved = await request('/api/v1/plugins/apps.core/operations/upsert_stack', {
                      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({
                        manifest_version: 1, id: 'browser-e2e-stack', name: 'Browser E2E Stack',
                        runtime: 'docker', app_ids: ['browser-e2e-catalog'], network: 'browser-e2e-private', enabled: true
                      })
                    });
                    const appsNavigation = [...document.querySelectorAll('#nav button')]
                      .find(button => button.getAttribute('aria-label') === 'Apps');
                    if (!appsNavigation) throw new Error('Apps workspace navigation did not render');
                    appsNavigation.click();
                    await delay(350);
                    const catalogCard = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                      .find(card => card.textContent.includes('Browser E2E Catalog')
                        && [...card.querySelectorAll('button')].some(button => button.textContent.trim() === 'Deploy'));
                    const catalogRendered = catalogSaved.status === 200 && Boolean(catalogCard)
                      && [...catalogCard.querySelectorAll('button')].some(button => button.textContent.trim() === 'Deploy');
                    const stackCard = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                      .find(card => card.textContent.includes('Browser E2E Stack'));
                    const stackRendered = stackSaved.status === 200 && Boolean(stackCard)
                      && ['Start', 'Stop', 'Restart'].every(label => [...stackCard.querySelectorAll('button')]
                        .some(button => button.textContent.trim() === label));
                    const manageStack = [...stackCard.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Manage workloads');
                    if (!manageStack) throw new Error('Stack workload management action did not render');
                    manageStack.click();
                    await delay(100);
                    const stackManagementRendered = document.querySelector('#plugin-page').textContent.includes('Manage Browser E2E Stack')
                      && document.querySelector('#plugin-page').textContent.includes('Decommission stack')
                      && document.querySelector('#plugin-page').textContent.includes('Managed volumes remain on disk');
                    const stackRemoved = await request('/api/v1/plugins/apps.core/operations/remove_stack', {
                      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({id: 'browser-e2e-stack'})
                    });
                    const stackAppRemoved = await request('/api/v1/plugins/apps.core/operations/remove', {
                      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({id: 'browser-e2e-catalog'})
                    });
                    const catalogRemoved = await request('/api/v1/plugins/apps.core/operations/remove_catalog', {
                      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({id: 'browser-e2e-catalog'})
                    });
                    return JSON.stringify({themeToggled, customizeOpen: customize.open === false, filesHidden: preferences.nav.files === false, settingsLoaded, adminFlow, appVisible, embedded, embedCleared, removed: removed.status, catalogRendered, catalogRemoved: catalogRemoved.status, stackAppSaved: stackAppSaved.status, stackAppRemoved: stackAppRemoved.status, stackRendered, stackManagementRendered, stackRemoved: stackRemoved.status});
                })()""",
            )
        )
        expected = {
            "themeToggled": True,
            "customizeOpen": True,
            "filesHidden": True,
            "settingsLoaded": True,
            "adminFlow": True,
            "appVisible": True,
            "embedded": True,
            "embedCleared": True,
            "removed": 200,
            "catalogRendered": True,
            "catalogRemoved": 200,
            "stackAppSaved": 200,
            "stackAppRemoved": 200,
            "stackRendered": True,
            "stackManagementRendered": True,
            "stackRemoved": 200,
        }
        if interaction != expected:
            raise RuntimeError(f"browser interaction flow failed: {interaction}")
        plugin_workspace = json.loads(
            evaluate(
                devtools,
                """(async () => {
                    const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                    const waitFor = async (predicate, description, timeout = 5000) => {
                      const deadline = Date.now() + timeout;
                      while (Date.now() < deadline) {
                        if (predicate()) return;
                        await delay(50);
                      }
                      throw new Error(`${description} did not render in time`);
                    };
                    const home = [...document.querySelectorAll('#nav button')]
                      .find(button => button.getAttribute('aria-label') === 'Home');
                    home.click();
                    await waitFor(
                      () => [...document.querySelectorAll('#plugin-tools .plugin-tool-card h3')]
                        .some(heading => heading.textContent.trim() === 'VPN'),
                      'VPN tool card',
                    );
                    const card = [...document.querySelectorAll('#plugin-tools .plugin-tool-card')]
                      .find(candidate => candidate.querySelector('h3')?.textContent.trim() === 'VPN');
                    const open = [...card.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Open tool');
                    open.click();
                    await waitFor(
                      () => document.querySelector('#plugin-page .plugin-workspace h2')?.textContent.trim() === 'VPN',
                      'VPN workspace',
                    );
                    const workspace = document.querySelector('#plugin-page .plugin-workspace');
                    const text = workspace.textContent;
                    return JSON.stringify({
                      workspace: Boolean(workspace),
                      providerSummary: text.includes('Tailscale / Headscale') && text.includes('WireGuard'),
                      rawDebugHidden: !text.includes('Advanced JSON') && !text.includes('Run query')
                        && !workspace.querySelector('pre, textarea'),
                      groupedTools: [...document.querySelectorAll('#plugin-tools .plugin-tool-tab')]
                        .some(tab => tab.textContent.includes('Connectivity')),
                    });
                })()""",
            )
        )
        expected_plugin_workspace = {
            "workspace": True,
            "providerSummary": True,
            "rawDebugHidden": True,
            "groupedTools": True,
        }
        if plugin_workspace != expected_plugin_workspace:
            raise RuntimeError(f"plugin workspace presentation failed: {plugin_workspace}")
        management_workspaces = json.loads(
            evaluate(
                devtools,
                """(async () => {
                    const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                    const waitFor = async (predicate, description, timeout = 5000) => {
                      const deadline = Date.now() + timeout;
                      while (Date.now() < deadline) {
                        if (predicate()) return;
                        await delay(50);
                      }
                      throw new Error(`${description} did not render in time`);
                    };
                    const expectedPlugins = new Set(['backup.sftp', 'storage.core', 'storage.raid', 'sync.core']);
                    const contributions = await fetch('/api/v1/ui/contributions').then(response => response.json());
                    const pages = contributions.filter(([plugin, item]) => expectedPlugins.has(plugin)
                      && (item.type === 'page' || item.type === 'workspace_page'));
                    if (pages.length !== expectedPlugins.size) {
                      throw new Error(`Expected management workspaces were unavailable: ${pages.map(([plugin]) => plugin)}`);
                    }
                    const checked = [];
                    for (const [plugin, item] of pages) {
                      const card = [...document.querySelectorAll('#plugin-tools .plugin-tool-card')]
                        .find(candidate => candidate.querySelector('h3')?.textContent.trim() === item.title);
                      const open = card && [...card.querySelectorAll('button')]
                        .find(button => button.textContent.trim() === 'Open tool');
                      if (!open) throw new Error(`${plugin} is not available from the grouped tools`);
                      open.click();
                      await waitFor(
                        () => document.querySelector('#plugin-page .plugin-workspace h2')?.textContent.trim() === item.title,
                        `${plugin} workspace`,
                      );
                      const workspace = document.querySelector('#plugin-page .plugin-workspace');
                      const text = workspace.textContent;
                      if (text.includes('Advanced JSON') || text.includes('Run query')
                        || workspace.querySelector('pre, textarea')) {
                        throw new Error(`${plugin} exposed a developer console`);
                      }
                      checked.push(plugin);
                    }
                    return JSON.stringify({ checked: checked.sort() });
                })()""",
            )
        )
        if management_workspaces != {"checked": ["backup.sftp", "storage.core", "storage.raid", "sync.core"]}:
            raise RuntimeError(f"management workspace presentation failed: {management_workspaces}")
        managed_editors = json.loads(
            evaluate(
                devtools,
                """(async () => {
                    const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                    const waitFor = async (predicate, description, timeout = 5000) => {
                      const deadline = Date.now() + timeout;
                      while (Date.now() < deadline) {
                        if (predicate()) return;
                        await delay(50);
                      }
                      throw new Error(`${description} did not render in time`);
                    };
                    const expectedPlugins = new Set(['shares.core', 'backup.core']);
                    const contributions = await fetch('/api/v1/ui/contributions').then(response => response.json());
                    const pages = contributions.filter(([plugin, item]) => expectedPlugins.has(plugin)
                      && (item.type === 'page' || item.type === 'workspace_page'));
                    if (pages.length !== expectedPlugins.size) {
                      throw new Error(`Expected guided workspaces were unavailable: ${pages.map(([plugin]) => plugin)}`);
                    }
                    const checked = [];
                    for (const [plugin, item] of pages) {
                      const card = [...document.querySelectorAll('#plugin-tools .plugin-tool-card')]
                        .find(candidate => candidate.querySelector('h3')?.textContent.trim() === item.title);
                      const open = card && [...card.querySelectorAll('button')]
                        .find(button => button.textContent.trim() === 'Open tool');
                      if (!open) throw new Error(`${plugin} is not available from the grouped tools`);
                      open.click();
                      await waitFor(
                        () => document.querySelector('#plugin-page .apps-manager h2')?.textContent.trim() === item.title,
                        `${plugin} guided workspace`,
                      );
                      const page = document.querySelector('#plugin-page');
                      const action = page.querySelector('.apps-manager > .file-browser-heading .ui-button');
                      if (!action || page.querySelector('pre, textarea')) {
                        throw new Error(`${plugin} does not use the shared management primitives`);
                      }
                      checked.push(plugin);
                    }
                    return JSON.stringify({ checked: checked.sort() });
                })()""",
            )
        )
        if managed_editors != {"checked": ["backup.core", "shares.core"]}:
            raise RuntimeError(f"guided workspace presentation failed: {managed_editors}")
        # Use a distinct Chromium profile so this is a real ordinary-user browser session, not an
        # administrator API assertion wearing the same cookie.
        verify_restricted_apps_workspace("browser e2e reset password")
        visibility_cleanup = json.loads(
            evaluate(
                devtools,
                """(async () => {
                    const csrf = sessionStorage.getItem('homekhelper.csrf');
                    const request = (url, options = {}) => fetch(url, {
                      ...options, credentials: 'same-origin',
                      headers: {'x-csrf-token': csrf, ...(options.headers || {})}
                    });
                    const rules = await request('/api/v1/policy/rules').then(response => response.json());
                    const removable = rules.filter(rule => rule.subject?.user === 'browser-e2e-user'
                      && (rule.resource === 'app:browser-e2e-access' || rule.resource === 'plugin:apps.core'));
                    const responses = await Promise.all([
                      request('/api/v1/plugins/apps.core/operations/remove', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({id: 'browser-e2e-access'})
                      }),
                      ...removable.map(rule => request(`/api/v1/policy/rules/${encodeURIComponent(rule.id)}`, {method: 'DELETE'})),
                    ]);
                    responses.push(await request('/api/v1/users/browser-e2e-user', {method: 'DELETE'}));
                    responses.push(await request('/api/v1/groups/browser-e2e-group', {method: 'DELETE'}));
                    return JSON.stringify(responses.map(response => response.status));
                })()""",
            )
        )
        if any(status not in {200, 204} for status in visibility_cleanup):
            raise RuntimeError(f"restricted Apps workspace fixture cleanup failed: {visibility_cleanup}")
        if CONTAINER_IMAGE:
            container_flow = json.loads(
                evaluate(
                    devtools,
                    f"""(async () => {{
                        const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                        const csrf = sessionStorage.getItem('homekhelper.csrf');
                        const request = (url, options = {{}}) => fetch(url, {{
                          ...options, credentials: 'same-origin',
                          headers: {{'x-csrf-token': csrf, ...(options.headers || {{}})}}
                        }});
                        const appId = 'browser-ui-container-e2e';
                        const network = 'browser-ui-container-network-e2e';
                        const runtime = {json.dumps(CONTAINER_RUNTIME)};
                        const runtimePlugin = runtime === 'apple_container' ? 'containers.apple' : `containers.${{runtime}}`;
                        const catalog = {{
                          manifest_version: 1, id: appId, name: 'Browser UI container E2E', runtime,
                          description: 'Disposable Docker UI test workload',
                          package: {{
                            format_version: 1, image: {json.dumps(CONTAINER_IMAGE)},
                            deployment: {{ports: [], volumes: [], networks: runtime === 'apple_container' ? [{{name: network, exposure: 'internal'}}] : [], secret_environment: [], requested_capabilities: [], privileged_access: [], launcher: null}}
                          }}
                        }};
                        const saved = await request('/api/v1/plugins/apps.core/operations/upsert_catalog', {{
                          method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify(catalog)
                        }});
                        if (saved.status !== 200) throw new Error('Could not save Docker UI catalog fixture');
                        const appsNavigation = [...document.querySelectorAll('#nav button')]
                          .find(button => button.getAttribute('aria-label') === 'Apps');
                        appsNavigation.click();
                        await delay(350);
                        const deploy = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                          .find(card => card.textContent.includes('Browser UI container E2E'))
                          ?.querySelector('button');
                        if (!deploy || deploy.textContent.trim() !== 'Deploy') throw new Error('Docker catalog deployment action did not render');
                        deploy.click();
                        await delay(100);
                        const deployForm = document.querySelector('#plugin-page form.manager-form');
                        deployForm.elements.url.value = 'https://container.example.test/';
                        deployForm.requestSubmit();
                        let deployed = false;
                        for (let attempt = 0; attempt < 20; attempt += 1) {{
                          await delay(250);
                          deployed = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                            .some(card => card.textContent.includes('Browser UI container E2E'));
                          if (deployed) break;
                        }}
                        const createStack = [...document.querySelectorAll('#plugin-page button')]
                          .find(button => button.textContent.trim() === '+ Create stack');
                        if (!deployed || !createStack) {{
                          const feedback = document.querySelector('#plugin-page .login-error:not([hidden])');
                          throw new Error(`Deployment did not return to the Apps manager: ${{feedback?.textContent || 'no UI error'}}`);
                        }}
                        createStack.click();
                        await delay(100);
                        const stackForm = document.querySelector('#plugin-page form.manager-form');
                        stackForm.elements.id.value = 'browser-ui-container-stack-e2e';
                        stackForm.elements.name.value = 'Browser UI container stack';
                        stackForm.elements.network.value = network;
                        stackForm.elements.network.dispatchEvent(new Event('input', {{bubbles: true}}));
                        stackForm.elements.app_ids.options[0].selected = true;
                        stackForm.requestSubmit();
                        let stackCreated = false;
                        for (let attempt = 0; attempt < 20; attempt += 1) {{
                          await delay(250);
                          stackCreated = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                            .some(card => card.textContent.includes('Browser UI container stack'));
                          if (stackCreated) break;
                        }}
                        // Exercise the graphical lifecycle controls, rather than only creating a
                        // stack through the API.  The state check is performed through the same
                        // capability-gated runtime query a normal administrator would use.
                        const stackCard = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                          .find(card => card.textContent.includes('Browser UI container stack'));
                        const runtimeState = async () => {{
                          const listed = await request(`/api/v1/plugins/${{runtimePlugin}}/operations/list`, {{
                            method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                          }});
                          if (!listed.ok) return null;
                          const output = String((await listed.json()).output || '');
                          return output.split('\n').filter(Boolean).some(line => {{
                            try {{
                              const record = JSON.parse(line);
                              const names = String(record.Names || record.names || '');
                              return names.includes(appId) && String(record.State || record.state || '').toLowerCase() === 'running';
                            }} catch {{
                              return false;
                            }}
                          }});
                        }};
                        const runStackControl = async (label, expectedRunning) => {{
                          const control = stackCard && [...stackCard.querySelectorAll('button')]
                            .find(button => button.textContent.trim() === label);
                          if (!control || control.disabled) throw new Error(`Stack ${{label}} control did not render`);
                          control.click();
                          for (let attempt = 0; attempt < 30 && control.disabled; attempt += 1) await delay(250);
                          if (control.disabled) throw new Error(`Stack ${{label}} control did not finish`);
                          for (let attempt = 0; attempt < 20; attempt += 1) {{
                            if ((await runtimeState()) === expectedRunning) return true;
                            await delay(250);
                          }}
                          return false;
                        }};
                        const stoppedViaUi = stackCreated && await runStackControl('Stop', false);
                        const startedViaUi = stoppedViaUi && await runStackControl('Start', true);
                        const restartedViaUi = startedViaUi && await runStackControl('Restart', true);
                        const cleanup = [];
                        cleanup.push((await request('/api/v1/plugins/apps.core/operations/remove_stack', {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id: 'browser-ui-container-stack-e2e'}})}})).status);
                        cleanup.push((await request(`/api/v1/plugins/${{runtimePlugin}}/operations/remove`, {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id: appId}})}})).status);
                        cleanup.push((await request('/api/v1/plugins/apps.core/operations/remove', {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id: appId}})}})).status);
                        cleanup.push((await request('/api/v1/plugins/apps.core/operations/remove_catalog', {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id: appId}})}})).status);
                        cleanup.push((await request(`/api/v1/plugins/${{runtimePlugin}}/operations/remove_network`, {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id: network}})}})).status);
                        const exposureId = 'browser-ui-container-exposure-e2e';
                        const exposureCatalog = {{
                          manifest_version: 1, id: exposureId, name: 'Browser UI external exposure', runtime,
                          description: 'Must be rejected until a publication provider exists',
                          package: {{
                            format_version: 1, image: {json.dumps(CONTAINER_IMAGE)},
                            deployment: {{ports: [], volumes: [], networks: [{{name: 'external-e2e', exposure: 'external'}}], secret_environment: [], requested_capabilities: [], privileged_access: [], launcher: null}}
                          }}
                        }};
                        const exposureSaved = await request('/api/v1/plugins/apps.core/operations/upsert_catalog', {{
                          method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify(exposureCatalog)
                        }});
                        const homeNavigation = [...document.querySelectorAll('#nav button')]
                          .find(button => button.getAttribute('aria-label') === 'Home');
                        homeNavigation?.click();
                        await delay(100);
                        appsNavigation.click();
                        await delay(350);
                        const exposureCard = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                          .find(card => card.textContent.includes('Browser UI external exposure'));
                        const exposureDeploy = exposureCard
                          ? [...exposureCard.querySelectorAll('button')]
                            .find(button => button.textContent.trim() === 'Deploy')
                          : null;
                        exposureDeploy?.click();
                        await delay(100);
                        const exposureBlocked = exposureSaved.status === 200 && Boolean(exposureDeploy)
                          && document.querySelector('#plugin-page')?.textContent.includes('network exposure not yet materialized: external-e2e (external)');
                        const exposureRemoved = await request('/api/v1/plugins/apps.core/operations/remove_catalog', {{
                          method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id: exposureId}})
                        }});
                        return JSON.stringify({{deployed, stackCreated, stoppedViaUi, startedViaUi, restartedViaUi, cleanup, exposureBlocked, exposureRemoved: exposureRemoved.status}});
                    }})()""",
                )
            )
            expected_container_flow = {
                "deployed": True,
                "stackCreated": True,
                "stoppedViaUi": True,
                "startedViaUi": True,
                "restartedViaUi": True,
                "cleanup": [200, 200, 200, 200, 200],
                "exposureBlocked": True,
                "exposureRemoved": 200,
            }
            if container_flow != expected_container_flow:
                raise RuntimeError(f"container browser flow failed: {container_flow}")
        print("Browser UI VM integration test passed.")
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
