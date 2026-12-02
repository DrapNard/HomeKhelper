#!/usr/bin/env python3
"""Run an authenticated browser XHR smoke test inside a disposable VM."""

from __future__ import annotations

import base64
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import signal
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit
import zipfile


BASE_URL = os.environ.get("HOMEKHELPER_UI_BASE_URL", "http://127.0.0.1:9080")
USERNAME = os.environ.get("HOMEKHELPER_UI_USERNAME", "integration-admin")
CHROMIUM = os.environ.get("HOMEKHELPER_CHROMIUM", "/usr/bin/chromium")
DEBUG_PORT = int(os.environ.get("HOMEKHELPER_UI_DEBUG_PORT", "0"))
CONTAINER_IMAGE = os.environ.get("HOMEKHELPER_UI_CONTAINER_IMAGE")
CONTAINER_UPDATE_IMAGE = os.environ.get("HOMEKHELPER_UI_CONTAINER_UPDATE_IMAGE")
CONTAINER_ROLLBACK_IMAGE = os.environ.get("HOMEKHELPER_UI_CONTAINER_ROLLBACK_IMAGE")
CONTAINER_FAILURE_IMAGE = (
    f"{CONTAINER_IMAGE.split('@sha256:')[0]}@sha256:{'0' * 64}" if CONTAINER_IMAGE else None
)
CONTAINER_RUNTIME = os.environ.get("HOMEKHELPER_UI_CONTAINER_RUNTIME", "docker")
UI_TEMP_ROOT_ENV = "HOMEKHELPER_UI_TEMP_ROOT"
UI_TEMP_ROOT_DEFAULT = "/var/tmp"
UI_TEMP_DIRECTORY_PREFIXES = {
    "browser": "homekhelper-ui-browser-",
    "restricted": "homekhelper-ui-browser-restricted-",
    "archive": "homekhelper-ui-archive-",
}

WEBSOCKET_CLOSE_MONITOR_SCRIPT = """(() => {
  const NativeWebSocket = window.WebSocket;
  window.__hkOpenWebSockets = 0;
  window.__hkWebSocketClosures = [];
  window.WebSocket = class extends NativeWebSocket {
    constructor(...args) {
      super(...args);
      this.__hkCloseRequested = false;
      const close = this.close.bind(this);
      this.close = (...closeArgs) => {
        this.__hkCloseRequested = true;
        return close(...closeArgs);
      };
      this.addEventListener('open', () => { window.__hkOpenWebSockets += 1; });
      this.addEventListener('close', event => {
        window.__hkOpenWebSockets -= 1;
        try {
          const parsed = new URL(String(args[0]), location.href);
          const host = parsed.hostname.endsWith('.editor.homekhelper.test')
            ? '*.editor.homekhelper.test' : parsed.hostname;
          window.__hkWebSocketClosures.push({
            host, path: parsed.pathname, code: event.code,
            was_clean: event.wasClean,
            reason_present: event.reason.length > 0,
            close_requested_by_page: this.__hkCloseRequested
          });
          if (window.__hkWebSocketClosures.length > 20) {
            window.__hkWebSocketClosures.shift();
          }
        } catch (_) {}
      }, {once: true});
    }
  };
})();"""

LUKS_UI_FIXTURE_SCRIPT = """(() => {
  const originalFetch = window.fetch.bind(window);
  const fixtureKey = '__homekhelperUiTestLuksFixture';
  const operations = [
    {
      id: 'enroll_recovery_key', title: 'Enroll recovery key', kind: 'Command',
      description: 'Enroll a recovery key.',
      input_example: {device:'/dev/vdb',device_identity:'253:16',current_secret_key:'disk-key',recovery_secret_key:'disk-recovery-key',confirmation:'ENROLL LUKS RECOVERY KEY /dev/vdb'},
    },
    {
      id: 'rotate_recovery_key', title: 'Replace recovery key', kind: 'Command',
      description: 'Replace a recovery key.',
      input_example: {device:'/dev/vdb',device_identity:'253:16',current_secret_key:'disk-key',old_recovery_secret_key:'disk-recovery-old',new_recovery_secret_key:'disk-recovery-new',confirmation:'ROTATE LUKS RECOVERY KEY /dev/vdb'},
    },
    {
      id: 'remove_recovery_key', title: 'Remove recovery key', kind: 'Command',
      description: 'Remove a recovery key.',
      input_example: {device:'/dev/vdb',device_identity:'253:16',current_secret_key:'disk-key',recovery_secret_key:'disk-recovery-key',confirmation:'REMOVE LUKS RECOVERY KEY /dev/vdb'},
    },
    {
      id: 'enable_boot_unlock', title: 'Enable TPM-backed boot unlock', kind: 'Command',
      description: 'Enroll a SecretStore key for boot unlock.',
      input_example: {device:'/dev/vdb',device_identity:'253:16',mount_id:'encrypted-media',secret_key:'disk-boot-key',filesystem_uuid:'00000000-0000-4000-8000-000000000001',filesystem:'btrfs',confirmation:'ENABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media'},
    },
    {
      id: 'disable_boot_unlock', title: 'Disable TPM-backed boot unlock', kind: 'Command',
      description: 'Remove the boot credential.',
      input_example: {device:'/dev/vdb',device_identity:'253:16',mount_id:'encrypted-media',confirmation:'DISABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media'},
    },
  ];
  const jsonResponse = (value) => new Response(JSON.stringify(value), {
    status: 200, headers: {'content-type':'application/json'},
  });
  window.__homekhelperUiTestLuksCalls = [];
  window.fetch = async (input, init = {}) => {
    if (sessionStorage.getItem(fixtureKey) !== '1') return originalFetch(input, init);
    const url = new URL(typeof input === 'string' ? input : input.url, location.href);
    const method = String(init.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();
    if (method === 'GET' && url.pathname === '/api/v1/ui/contributions') {
      const response = await originalFetch(input, init);
      const contributions = await response.json();
      if (!contributions.some(([plugin, item]) => plugin === 'storage.luks' && item.title === 'LUKS browser fixture')) {
        contributions.push(['storage.luks', {
          type: 'workspace_page', workspace_id: 'storage', workspace_title: 'Storage',
          workspace_icon: 'folder', route: '/plugins/storage.luks',
          title: 'LUKS browser fixture', icon: 'key',
        }]);
      }
      return jsonResponse(contributions);
    }
    if (method === 'GET' && url.pathname === '/api/v1/plugins/storage.luks/operations') {
      return jsonResponse(operations);
    }
    if (method === 'POST' && url.pathname === '/api/v1/plugins/storage.core/operations/list') {
      return jsonResponse([{id:'vdb',identity:'253:16',size_bytes:1024}]);
    }
    if (method === 'POST' && url.pathname.startsWith('/api/v1/plugins/storage.luks/operations/')) {
      const operation = url.pathname.split('/').at(-1);
      const headers = new Headers(init.headers || (input instanceof Request ? input.headers : undefined));
      const body = JSON.parse(init.body || '{}');
      window.__homekhelperUiTestLuksCalls.push({
        operation, body,
        elevated: Boolean(headers.get('x-homekhelper-host-access-token')),
        csrf: Boolean(headers.get('x-csrf-token')),
      });
      const resultName = {
        enroll_recovery_key: 'recovery_key_enrolled',
        rotate_recovery_key: 'recovery_key_rotated',
        remove_recovery_key: 'recovery_key_removed',
      }[operation];
      return resultName ? jsonResponse({device:body.device,[resultName]:true}) : jsonResponse({});
    }
    return originalFetch(input, init);
  };
})();"""

if CONTAINER_RUNTIME not in {"docker", "podman", "apple_container"}:
    raise RuntimeError("container UI test runtime must be docker, podman, or apple_container")


def ui_temporary_root() -> Path:
    """Return the configured private-test parent without following a symlink at its leaf."""
    configured_root = Path(os.environ.get(UI_TEMP_ROOT_ENV, UI_TEMP_ROOT_DEFAULT)).expanduser()
    if not configured_root.is_absolute() or configured_root.is_symlink():
        raise RuntimeError(f"{UI_TEMP_ROOT_ENV} must name an absolute, non-symlink directory")
    try:
        root = configured_root.resolve(strict=True)
    except OSError as error:
        raise RuntimeError(f"UI temporary root is unavailable: {configured_root}") from error
    if not root.is_dir():
        raise RuntimeError(f"UI temporary root is not a directory: {root}")
    return root


def create_ui_temporary_directory(kind: str) -> Path:
    """Create a unique mode-0700 directory below the configured UI test root."""
    try:
        prefix = UI_TEMP_DIRECTORY_PREFIXES[kind]
    except KeyError as error:
        raise ValueError(f"unsupported UI temporary directory kind: {kind}") from error
    path = Path(tempfile.mkdtemp(prefix=prefix, dir=ui_temporary_root()))
    os.chmod(path, stat.S_IRWXU)
    return path


def cleanup_ui_temporary_directory(path: Path, kind: str) -> None:
    """Remove only an owned private directory directly below the configured root."""
    try:
        prefix = UI_TEMP_DIRECTORY_PREFIXES[kind]
    except KeyError as error:
        raise ValueError(f"unsupported UI temporary directory kind: {kind}") from error
    if path.is_symlink() or not path.is_absolute() or not path.name.startswith(prefix):
        raise RuntimeError(f"refusing to clean an unexpected UI temporary path: {path}")
    root = ui_temporary_root()
    if path.parent.resolve(strict=True) != root:
        raise RuntimeError(f"refusing to clean a UI temporary path outside {root}")
    try:
        details = path.lstat()
    except FileNotFoundError:
        return
    if (
        not stat.S_ISDIR(details.st_mode)
        or details.st_uid != os.geteuid()
        or stat.S_IMODE(details.st_mode) != stat.S_IRWXU
        or path.resolve(strict=True).parent != root
    ):
        raise RuntimeError(f"refusing to clean a non-private UI temporary directory: {path}")
    for attempt in range(8):
        try:
            shutil.rmtree(path)
            return
        except OSError as error:
            if error.errno not in (errno.ENOTEMPTY, errno.EBUSY) or attempt == 7:
                raise
            # Chromium can finish flushing profile/crash data just after its process group exits.
            time.sleep(0.1 * (attempt + 1))


def self_test_ui_temporary_directories() -> None:
    """Exercise unique allocation and strict cleanup without starting Chromium or a VM."""
    with tempfile.TemporaryDirectory(
        prefix="homekhelper-ui-temp-parent-", dir=UI_TEMP_ROOT_DEFAULT
    ) as parent:
        os.environ[UI_TEMP_ROOT_ENV] = parent
        first = create_ui_temporary_directory("browser")
        second = create_ui_temporary_directory("archive")
        assert first != second
        assert first.parent == Path(parent)
        assert second.parent == Path(parent)
        assert stat.S_IMODE(first.stat().st_mode) == stat.S_IRWXU
        assert stat.S_IMODE(second.stat().st_mode) == stat.S_IRWXU
        (first / "profile-data").write_text("fixture", encoding="utf-8")
        try:
            cleanup_ui_temporary_directory(Path(parent), "browser")
        except RuntimeError:
            pass
        else:
            raise AssertionError("cleanup accepted its parent instead of a created child")
        cleanup_ui_temporary_directory(first, "browser")
        assert not first.exists()
        assert second.is_dir(), "cleanup removed a sibling temporary directory"
        cleanup_ui_temporary_directory(second, "archive")

        marker = Path(parent) / "child-survived-browser-stop"
        child_code = (
            "import pathlib,sys,time; time.sleep(0.4); "
            "pathlib.Path(sys.argv[1]).write_text('survived', encoding='utf-8')"
        )
        parent_code = (
            "import subprocess,sys,time; "
            "subprocess.Popen([sys.executable, '-c', sys.argv[1], sys.argv[2]]); "
            "print('ready', flush=True); time.sleep(30)"
        )
        process = subprocess.Popen(
            [sys.executable, "-c", parent_code, child_code, str(marker)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            start_new_session=True,
        )
        try:
            if process.stdout is None or process.stdout.readline().strip() != "ready":
                raise AssertionError("browser-stop process group did not start")
            stop_chromium(process)
        finally:
            if process.poll() is None:
                stop_chromium(process)
            if process.stdout is not None:
                process.stdout.close()
        time.sleep(0.5)
        assert not marker.exists(), "browser child kept writing after profile cleanup began"
        assert not second.exists()
    print("UI temporary directory allocation and bounded cleanup checks passed.")


def office_docx_fixture_base64() -> str:
    document = (
        b'<?xml version="1.0"?><w:document xmlns:w="urn:word"><w:body>'
        b'<w:p><w:r><w:t>Hello from the Office preview fixture</w:t></w:r></w:p>'
        b'</w:body></w:document>'
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("word/document.xml", document)
    return base64.b64encode(buffer.getvalue()).decode("ascii")


def compose_browser_expression(
    *,
    stage: str,
    prefix: str,
    service: str,
    image: str,
    host_port: int,
    runtime: str,
    publish_proxy: bool = False,
    remove_service: str | None = None,
) -> str:
    """Build one browser step for the verified-candidate Compose acceptance flow."""
    parameters = {
        "stage": stage,
        "prefix": prefix,
        "service": service,
        "image": image,
        "hostPort": host_port,
        "runtime": runtime,
        "publishProxy": publish_proxy,
        "removeService": remove_service,
    }
    encoded = json.dumps(parameters)
    return f"""(async () => {{
      const test = {encoded};
      const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
      const csrf = sessionStorage.getItem('homekhelper.csrf');
      const request = async (url, options = {{}}) => {{
        try {{
          return await fetch(url, {{
            ...options, credentials: 'same-origin',
            headers: {{'x-csrf-token': csrf, ...(options.headers || {{}})}}
          }});
        }} catch (error) {{
          throw new Error(`Compose ${{test.stage}} fetch failed for ${{url}}: ${{String(error?.message || error)}}`);
        }}
      }};
      const appId = `${{test.prefix}}-${{test.service}}`;
      const root = document.querySelector('#plugin-page');
      const waitFor = async (predicate, label, attempts = 120) => {{
        for (let attempt = 0; attempt < attempts; attempt += 1) {{
          const value = await predicate();
          if (value) return value;
          await delay(100);
        }}
        const pageState = {{
          title: document.querySelector('#page-title')?.textContent.trim() || null,
          pluginPageHidden: root.hidden,
          pluginPageClass: root.className,
          appsManagerRendered: Boolean(root.querySelector('.apps-manager')),
          buttons: [...root.querySelectorAll('button')]
            .map(button => button.textContent.trim())
            .filter(Boolean)
            .slice(0, 20),
        }};
        throw new Error(`Timed out waiting for ${{label}}; page state: ${{JSON.stringify(pageState)}}`);
      }};
      const chooseCompose = async () => {{
        const button = await waitFor(
          () => [...root.querySelectorAll('button')]
            .find(candidate => candidate.textContent.trim() === 'Import Compose'),
          'Apps manager Import Compose action',
        );
        button.click();
        await waitFor(() => root.querySelector('input[type="file"]'), 'Compose file input');
        const form = root.querySelector('form.manager-form');
        const chooser = form.querySelector('input[type="file"]');
        const runtime = form.querySelector('[name="runtime"]');
        const prefix = form.querySelector('[name="prefix"]');
        if (!runtime || !prefix) throw new Error('Compose import fields did not render');
        runtime.value = test.runtime;
        runtime.dispatchEvent(new Event('change', {{bubbles: true}}));
        prefix.value = test.prefix;
        prefix.dispatchEvent(new Event('input', {{bubbles: true}}));
        const documentText = `services:\n  ${{test.service}}:\n    image: ${{test.image}}\n    ports:\n      - "${{test.hostPort}}:80"\n    networks:\n      - private\nnetworks:\n  private: {{}}\n`;
        const transfer = new DataTransfer();
        transfer.items.add(new File([documentText], 'homekhelper-compose-e2e.yaml', {{type: 'text/yaml'}}));
        chooser.files = transfer.files;
        chooser.dispatchEvent(new Event('change', {{bubbles: true}}));
        return form;
      }};
      const appsNavigation = [...document.querySelectorAll('#nav button')]
        .find(button => button.getAttribute('aria-label') === 'Apps');
      if (!appsNavigation) throw new Error('Apps navigation did not render');
      appsNavigation.click();
      await delay(250);

      if (test.stage === 'import') {{
        const form = await chooseCompose();
        const submit = [...form.querySelectorAll('button')]
          .find(button => button.textContent.trim() === 'Import catalog entries');
        if (!submit) throw new Error('Compose catalog import button did not render');
        form.requestSubmit(submit);
        const catalog = await waitFor(async () => {{
          const response = await request('/api/v1/plugins/apps.core/operations/list_catalog', {{
            method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
          }});
          if (!response.ok) return null;
          return (await response.json()).find(entry => entry.id === appId);
        }}, 'imported Compose catalog entry');
        const apps = await request('/api/v1/plugins/apps.core/operations/list', {{
          method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
        }});
        const runtime = await request(`/api/v1/plugins/containers.${{test.runtime}}/operations/list`, {{
          method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
        }});
        return JSON.stringify({{catalogImported: Boolean(catalog), launcherAbsent: apps.ok
          && !(await apps.json()).some(app => app.id === appId), runtimeInspectable: runtime.ok}});
      }}

      const form = await chooseCompose();
      // The reconciliation preview renders the proxy editors, launcher inputs, and removal
      // controls. Keep those controls after the preview, as they do not exist before it.
      const previewButton = [...form.querySelectorAll('button')]
        .find(button => button.textContent.trim() === 'Preview reconciliation');
      if (!previewButton) throw new Error('Compose reconciliation preview button did not render');
      const runtimeSnapshots = [];
      const operationTrace = [];
      const originalFetch = window.fetch.bind(window);
      window.fetch = async (input, options) => {{
        const requestPath = String(input).split('?')[0];
        let response;
        try {{
          response = await originalFetch(input, options);
        }} catch (error) {{
          if (requestPath.includes('/api/v1/plugins/')) {{
            operationTrace.push({{at: Date.now(), path: requestPath, method: options?.method || 'GET',
              error: String(error?.message || error)}});
          }}
          throw error;
        }}
        if (requestPath.includes('/api/v1/plugins/')) {{
          const traceEntry = {{at: Date.now(), path: requestPath, method: options?.method || 'GET',
            status: response.status}};
          if (requestPath.endsWith('/api/v1/plugins/network.external-exposure/operations/replace_compose_state')) {{
            try {{ traceEntry.requestBody = JSON.parse(options?.body || '{{}}'); }}
            catch (error) {{ traceEntry.requestBodyError = String(error?.message || error); }}
          }}
          operationTrace.push(traceEntry);
          if (requestPath.endsWith('/api/v1/plugins/vpn.reverse-proxy/operations/list')) {{
            try {{
              const routes = await response.clone().json();
              operationTrace[operationTrace.length - 1].routes = Array.isArray(routes)
                ? routes.filter(route => String(route?.app_id || '').startsWith(test.prefix))
                : routes;
            }} catch (error) {{
              operationTrace[operationTrace.length - 1].routeReadError = String(error?.message || error);
            }}
          }}
        }}
        if (requestPath.endsWith(`/api/v1/plugins/containers.${{test.runtime}}/operations/list`)) {{
          try {{
            const result = await response.clone().json();
            const output = String(result?.output || '');
            const containers = output.split('\\n').filter(Boolean).flatMap(line => {{
              try {{
                const record = JSON.parse(line);
                const name = String(record.Names || record.names || record.Name || record.name || '');
                return name ? [{{
                  name,
                  state: String(record.State || record.state || ''),
                  status: String(record.Status || record.status || ''),
                }}] : [];
              }} catch {{ return []; }}
            }});
            runtimeSnapshots.push({{point: 'runtime-list', at: Date.now(), status: response.status,
              containers: containers.filter(item => item.name.includes(appId)).slice(0, 10)}});
          }} catch (error) {{
            runtimeSnapshots.push({{point: 'runtime-list-parse-error', at: Date.now(),
              error: String(error?.message || error)}});
          }}
        }}
        return response;
      }};
      previewButton.click();
      const applyButton = await waitFor(() => {{
        const feedback = form.querySelector('.ui-alert--danger:not([hidden])');
        if (feedback) throw new Error(`${{feedback.textContent.trim()}}; operation trace: ${{JSON.stringify(operationTrace)}}`);
        return [...form.querySelectorAll('button')]
          .find(button => button.textContent.trim() === 'Apply reconciliation' && !button.disabled);
      }}, 'Compose reconciliation preview');
      if (test.publishProxy) {{
        const fieldset = [...form.querySelectorAll('fieldset')]
          .find(candidate => candidate.querySelector('legend')?.textContent.trim() === 'Reverse proxy');
        if (!fieldset) throw new Error('Compose reverse-proxy controls did not render');
        const enabled = fieldset.querySelector('input[type="checkbox"]');
        const selects = [...fieldset.querySelectorAll('select')];
        if (!enabled || selects.length < 3) throw new Error('Compose proxy controls are incomplete');
        enabled.checked = true;
        enabled.dispatchEvent(new Event('change', {{bubbles: true}}));
        selects[0].value = String(test.hostPort);
        selects[1].value = 'vpn.reverse-proxy.caddy';
        selects[2].value = 'vpn';
        const hostname = fieldset.querySelector('[name="proxy-hostname"]');
        const bind = fieldset.querySelector('[name="proxy-vpn-bind"]');
        if (!hostname || !bind) throw new Error('Compose proxy hostname or VPN bind field is missing');
        hostname.value = 'compose-candidate-e2e.homekhelper.test';
        bind.value = '127.0.0.1';
      }}
      if (test.stage === 'remove') {{
        const removal = form.querySelector(`[data-compose-removal="${{CSS.escape(test.removeService)}}"]`);
        if (!removal) throw new Error(`Compose removal candidate ${{test.removeService}} did not render`);
        removal.checked = true;
        removal.dispatchEvent(new Event('change', {{bubbles: true}}));
        const confirmation = form.querySelector('[name="removal-confirmation"]');
        if (!confirmation) throw new Error('Compose removal confirmation did not render');
        confirmation.value = `REMOVE COMPOSE WORKLOADS ${{test.prefix}}`;
        confirmation.dispatchEvent(new Event('input', {{bubbles: true}}));
      }}
      if (test.stage === 'deploy' || test.stage === 'remove') {{
        const launcher = form.querySelector(`[name="launcher-${{CSS.escape(appId)}}"]`);
        if (!launcher) throw new Error('Compose deployment launcher URL did not render');
        launcher.value = test.stage === 'deploy'
          ? 'https://compose-candidate-e2e.homekhelper.test/'
          : 'https://compose-replacement.invalid/';
        launcher.dispatchEvent(new Event('input', {{bubbles: true}}));
      }}
      const runtimeResponse = await request(`/api/v1/plugins/containers.${{test.runtime}}/operations/list`, {{
        method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
      }});
      const runtimeBeforeApply = runtimeResponse.ok ? await runtimeResponse.json() : null;
      const runtimeNames = (runtimeBeforeApply?.output || '').split('\\n').filter(Boolean).flatMap(line => {{
        try {{
          const record = JSON.parse(line);
          return [String(record.Names || record.names || record.Name || record.name || '')];
        }} catch {{ return []; }}
      }});
      runtimeSnapshots.push({{point: 'before-apply', names: runtimeNames}});
      if (test.stage === 'update' && !runtimeNames.some(name => name.includes(appId))) {{
        throw new Error(`Compose update inventory lost ${{appId}} before Apply; runtime observations: ${{JSON.stringify(runtimeSnapshots)}}; operation trace: ${{JSON.stringify(operationTrace)}}`);
      }}
      const invalidControls = [...form.elements]
        .filter(control => typeof control.checkValidity === 'function' && !control.checkValidity())
        .map(control => ({{name: control.name || control.type, type: control.type,
          required: control.required, message: control.validationMessage}}));
      if (invalidControls.length) {{
        throw new Error(`Compose ${{test.stage}} form is invalid before Apply: ${{JSON.stringify(invalidControls)}}`);
      }}
      applyButton.click();
      let finalState;
      let finalStateRequestError = null;
      try {{
        try {{
          await waitFor(() => {{
            const feedback = form.querySelector('.ui-alert--danger:not([hidden])');
            if (feedback) throw new Error(`${{feedback.textContent.trim()}}; operation trace: ${{JSON.stringify(operationTrace)}}`);
            const toastText = document.querySelector('#toast')?.textContent.trim() || '';
            return toastText.startsWith('Compose reconciled:') && !form.isConnected;
          }}, `Compose ${{test.stage}} apply handler completion`, 600);
          finalState = await waitFor(async () => {{
        const feedback = form.querySelector('.ui-alert--danger:not([hidden])');
        if (feedback) throw new Error(`${{feedback.textContent.trim()}}; runtime observations: ${{JSON.stringify(runtimeSnapshots)}}; operation trace: ${{JSON.stringify(operationTrace)}}`);
        let catalogResponse, appResponse, stackResponse, routeResponse, runtimeResponse;
        try {{
          [catalogResponse, appResponse, stackResponse, routeResponse, runtimeResponse] = await Promise.all([
            request('/api/v1/plugins/apps.core/operations/list_catalog', {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'}}),
            request('/api/v1/plugins/apps.core/operations/list', {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'}}),
            request('/api/v1/plugins/apps.core/operations/list_stacks', {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'}}),
            request('/api/v1/plugins/vpn.reverse-proxy/operations/list', {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'}}),
            request(`/api/v1/plugins/containers.${{test.runtime}}/operations/list`, {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'}}),
          ]);
        }} catch (error) {{
          finalStateRequestError = String(error?.message || error);
          return null;
        }}
        if ([catalogResponse, appResponse, stackResponse, routeResponse, runtimeResponse].some(response => !response.ok)) return null;
        const [catalog, apps, stacks, routes, runtimeResult] = await Promise.all([
          catalogResponse.json(), appResponse.json(), stackResponse.json(), routeResponse.json(), runtimeResponse.json()
        ]);
        const app = catalog.find(entry => entry.id === appId);
        const launcher = apps.find(entry => entry.id === appId);
        const stack = stacks.find(entry => entry.id === test.prefix);
        const route = routes.find(entry => entry.app_id === appId);
        const runtimeOutput = String(runtimeResult.output || '');
        const runtimePresent = runtimeOutput.split('\\n').filter(Boolean).some(line => {{
          try {{ const record = JSON.parse(line); return String(record.Names || record.names || record.Name || record.name || '').includes(appId); }}
          catch {{ return false; }}
        }});
        if (test.stage === 'remove') {{
          if (catalog.some(entry => entry.id === test.removeService)
            || apps.some(entry => entry.id === test.removeService)
            || runtimeOutput.includes(test.removeService)
            || routes.some(entry => entry.app_id === test.removeService)) return null;
        }} else if (!app || !launcher || !stack || !runtimePresent) return null;
        if (test.stage === 'deploy' && (!route || route.upstream_port !== test.hostPort)) return null;
        if (test.stage === 'update' && (!route || route.upstream_port !== test.hostPort
          || app.package?.image !== test.image)) return null;
        if (test.stage === 'remove' && routes.some(entry => entry.app_id === test.removeService)) return null;
        return {{catalogImage: app?.package?.image || null, launcher: launcher?.url || null,
          stackMembers: stack?.app_ids || [], routeId: route?.id || null,
          routePort: route?.upstream_port || null, runtimePresent, removed: test.stage === 'remove'}};
          }}, `Compose ${{test.stage}} final state`);
        }} catch (error) {{
          throw new Error(`${{error?.message || error}}; last API request error: ${{finalStateRequestError || 'none'}}; operation trace: ${{JSON.stringify(operationTrace)}}`);
        }}
      }} finally {{
        window.fetch = originalFetch;
      }}
      return JSON.stringify(finalState);
    }})()"""


def cleanup_compose_browser_expression(prefix: str, runtime: str) -> str:
    parameters = json.dumps({"prefix": prefix, "runtime": runtime})
    return f"""(async () => {{
      const test = {parameters};
      const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
      const csrf = sessionStorage.getItem('homekhelper.csrf');
      const request = (url, options = {{}}) => fetch(url, {{
        ...options, credentials: 'same-origin',
        headers: {{'x-csrf-token': csrf, ...(options.headers || {{}})}}
      }});
      const post = (plugin, operation, body) => request(
        `/api/v1/plugins/${{plugin}}/operations/${{operation}}`,
        {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify(body)}}
      );
      const readPost = async (plugin, operation, body = {{}}) => {{
        let lastError = null;
        for (let attempt = 0; attempt < 3; attempt += 1) {{
          try {{
            const response = await post(plugin, operation, body);
            if (response.ok || response.status < 500) return response;
            lastError = new Error(`HTTP ${{response.status}} from ${{plugin}}/${{operation}}`);
          }} catch (error) {{
            lastError = error;
          }}
          if (attempt < 2) await delay(100 * (attempt + 1));
        }}
        throw lastError || new Error(`Could not read ${{plugin}}/${{operation}}`);
      }};
      const appIds = [`${{test.prefix}}-web`, `${{test.prefix}}-replacement`];
      const plugin = `containers.${{test.runtime}}`;
      const failures = [];
      let routeResponse, appResponse, catalogResponse, stackResponse, runtimeResponse;
      try {{
        [routeResponse, appResponse, catalogResponse, stackResponse, runtimeResponse] = await Promise.all([
          readPost('vpn.reverse-proxy', 'list'), readPost('apps.core', 'list'),
          readPost('apps.core', 'list_catalog'), readPost('apps.core', 'list_stacks'),
          readPost(plugin, 'list')
        ]);
      }} catch (error) {{
        return JSON.stringify({{clean: false, failures: [`could not inspect Compose fixtures: ${{String(error?.message || error)}}`]}});
      }}
      if (!routeResponse.ok || !appResponse.ok || !catalogResponse.ok || !stackResponse.ok || !runtimeResponse.ok) {{
        return JSON.stringify({{clean: false, failures: ['could not inspect Compose fixtures']}});
      }}
      const [routes, apps, catalog, stacks, runtimeResult] = await Promise.all([
        routeResponse.json(), appResponse.json(), catalogResponse.json(), stackResponse.json(), runtimeResponse.json()
      ]);
      for (const route of routes.filter(entry => appIds.includes(entry?.app_id))) {{
        const result = await post('vpn.reverse-proxy', 'remove', {{id: route.id}});
        if (!result.ok) failures.push(`route ${{route.id}}`);
      }}
      if (routes.some(entry => appIds.includes(entry?.app_id))) {{
        const applied = await post('vpn.reverse-proxy.caddy', 'apply', {{}});
        if (!applied.ok) failures.push('Caddy apply');
      }}
      const runtimeOutput = String(runtimeResult.output || '');
      for (const id of appIds) {{
        const present = runtimeOutput.split('\\n').filter(Boolean).some(line => {{
          try {{ const record = JSON.parse(line); return String(record.Names || record.names || record.Name || record.name || '').includes(id); }}
          catch {{ return false; }}
        }});
        if (present) {{
          if (!(await post(plugin, 'stop', {{id}})).ok) failures.push(`stop ${{id}}`);
          if (!(await post(plugin, 'remove', {{id}})).ok) failures.push(`remove runtime ${{id}}`);
        }}
        if (apps.some(app => app.id === id)) {{
          if (!(await post('apps.core', 'retire_workload', {{id}})).ok) failures.push(`retire launcher ${{id}}`);
        }}
        if (catalog.some(entry => entry.id === id)) {{
          if (!(await post('apps.core', 'remove_catalog', {{id}})).ok) failures.push(`remove catalog ${{id}}`);
        }}
      }}
      if (stacks.some(stack => stack.id === test.prefix)) {{
        if (!(await post('apps.core', 'remove_stack', {{id: test.prefix}})).ok) failures.push('remove stack');
      }}
      let networksResponse;
      try {{
        networksResponse = await readPost(plugin, 'list_networks');
      }} catch (error) {{
        failures.push(`could not inspect managed networks: ${{String(error?.message || error)}}`);
        return JSON.stringify({{clean: false, failures}});
      }}
      if (!networksResponse.ok) failures.push('inspect networks');
      else {{
        const networkOutput = String((await networksResponse.json()).output || '');
        const networkExists = networkOutput.split('\\n').filter(Boolean).some(line => {{
          try {{ const record = JSON.parse(line); return (record.Name || record.name) === `${{test.prefix}}-private`; }} catch {{ return false; }}
        }});
        if (networkExists && !(await post(plugin, 'remove_network', {{id: `${{test.prefix}}-private`}})).ok) {{
          failures.push('remove managed network');
        }}
      }}
      return JSON.stringify({{clean: failures.length === 0, failures}});
    }})()"""


def compose_browser_network_events(devtools: DevTools) -> list[dict[str, object]]:
    """Return sanitized CDP request lifecycle data for the Compose preview API calls."""
    request_paths = {
        str(event["request_id"]): str(event["path"])
        for event in devtools.navigation_events
        if event.get("event") == "Network.requestWillBeSent"
        and isinstance(event.get("request_id"), str)
        and isinstance(event.get("path"), str)
    }
    relevant: list[dict[str, object]] = []
    for event in devtools.navigation_events:
        path = event.get("path") or request_paths.get(str(event.get("request_id", "")))
        if not isinstance(path, str) or not path.startswith("/api/v1/plugins/"):
            continue
        record = {
            key: event[key]
            for key in (
                "event",
                "request_id",
                "http_method",
                "status",
                "errorText",
                "blockedReason",
                "corsErrorStatus",
            )
            if key in event
        }
        record["path"] = path
        relevant.append(record)
    return relevant


def verify_compose_caddy_route(hostname: str, port: int) -> None:
    include = Path("/etc/caddy/Caddyfile.d/homekhelper.caddy")
    last_error = "Caddy did not publish the Compose route"
    for _ in range(30):
        try:
            configuration = include.read_text(encoding="utf-8")
            if hostname in configuration and f"reverse_proxy 127.0.0.1:{port}" in configuration:
                response = subprocess.run(
                    [
                        "curl",
                        "--fail",
                        "--silent",
                        "--show-error",
                        "--insecure",
                        "--resolve",
                        f"{hostname}:443:127.0.0.1",
                        f"https://{hostname}/",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if response.returncode == 0 and "Welcome to nginx!" in response.stdout:
                    return
                last_error = response.stderr.strip() or response.stdout.strip() or last_error
        except (OSError, subprocess.TimeoutExpired) as error:
            last_error = str(error)
        time.sleep(1)
    raise RuntimeError(f"live Caddy Compose route check failed for port {port}: {last_error}")


class DevTools:
    def __init__(self, websocket_url: str, connect_timeout: float = 10) -> None:
        _, _, authority_and_path = websocket_url.partition("ws://")
        authority, _, path = authority_and_path.partition("/")
        host, port = authority.rsplit(":", 1)
        self.socket = socket.create_connection((host, int(port)), timeout=connect_timeout)
        # Container image replacement and recovery perform several real runtime calls. Let the
        # browser evaluation observe the full sequence on a one-vCPU guest without mistaking slow
        # cold-start I/O for a DevTools disconnect.
        self.socket.settimeout(300)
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
        self.pending_responses: dict[int, dict] = {}
        self.network_events: list[dict[str, object]] = []
        self.tracked_network_requests: set[str] = set()
        self.capture_navigation_network = False
        self.navigation_events: list[dict[str, object]] = []
        self.websocket_handshakes: list[dict[str, object]] = []
        # CDP observes sockets created by workers as well as the page's window.
        # Keep only non-secret transport metadata; never retain query strings,
        # frames, cookies, or handshake headers.
        self.websocket_connections: dict[str, dict[str, object]] = {}
        self.websocket_target_types: dict[str, str] = {}
        self.attached_target_types: set[str] = set()
        self.pending_target_commands: list[tuple[str, str, dict[str, object]]] = []
        self.draining_target_commands = False
        self.enabled_network_targets: set[str] = set()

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

    def command(
        self, method: str, *, session_id: str | None = None, **params: object
    ) -> dict:
        if not self.draining_target_commands and self.pending_target_commands:
            self.draining_target_commands = True
            try:
                while self.pending_target_commands:
                    pending_method, pending_session, pending_params = (
                        self.pending_target_commands.pop(0)
                    )
                    self.command(
                        pending_method,
                        session_id=pending_session,
                        **pending_params,
                    )
                    if pending_method == "Network.enable":
                        self.enabled_network_targets.add(pending_session)
            finally:
                self.draining_target_commands = False
        self.sequence += 1
        identifier = self.sequence
        command: dict[str, object] = {
            "id": identifier,
            "method": method,
            "params": params,
        }
        if session_id is not None:
            command["sessionId"] = session_id
        message = json.dumps(command).encode()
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
        deferred = self.pending_responses.pop(identifier, None)
        if deferred is not None:
            if "error" in deferred:
                raise RuntimeError(f"DevTools {method} failed: {deferred['error']}")
            return deferred["result"]
        while True:
            response = self._receive()
            response_id = response.get("id")
            if response_id == identifier:
                if "error" in response:
                    raise RuntimeError(f"DevTools {method} failed: {response['error']}")
                return response["result"]
            if isinstance(response_id, int):
                self.pending_responses[response_id] = response
            if response.get("method") == "Runtime.consoleAPICalled":
                parameters = response.get("params", {})
                values = [
                    item.get("value")
                    for item in parameters.get("args", [])
                    if isinstance(item, dict)
                ]
                marker = next(
                    (
                        value
                        for value in values
                        if isinstance(value, str) and value.startswith("HK_UI_E2E:")
                    ),
                    None,
                )
                if marker:
                    print(marker, file=sys.stderr, flush=True)
            elif response.get("method") in {
                "Network.requestWillBeSent",
                "Network.responseReceived",
                "Network.loadingFailed",
                "Network.webSocketCreated",
                "Network.webSocketHandshakeResponseReceived",
                "Network.webSocketFrameError",
                "Network.webSocketFrameSent",
                "Network.webSocketFrameReceived",
                "Network.webSocketClosed",
            }:
                self._record_network_event(response)
            elif response.get("method") == "Target.attachedToTarget":
                self._attach_worker_network(response)

    def _attach_worker_network(self, response: dict) -> None:
        parameters = response.get("params", {})
        if not isinstance(parameters, dict):
            return
        target_session = parameters.get("sessionId")
        target = parameters.get("targetInfo", {})
        if not isinstance(target_session, str) or not isinstance(target, dict):
            return
        target_type = target.get("type")
        if isinstance(target_type, str):
            self.attached_target_types.add(target_type)
        if target_type in {"page", "iframe"}:
            self.websocket_target_types[target_session] = target_type
            self.pending_target_commands.extend(
                [
                    ("Network.enable", target_session, {}),
                    (
                        "Target.setAutoAttach",
                        target_session,
                        {
                            "autoAttach": True,
                            "waitForDebuggerOnStart": True,
                            "flatten": True,
                        },
                    ),
                    ("Runtime.runIfWaitingForDebugger", target_session, {}),
                ]
            )
            return
        if target_type not in {"worker", "shared_worker", "service_worker"}:
            return
        self.websocket_target_types[target_session] = target_type
        self.pending_target_commands.extend(
            [
                ("Network.enable", target_session, {}),
                ("Runtime.runIfWaitingForDebugger", target_session, {}),
            ]
        )


    def _record_network_event(self, response: dict) -> None:
        if response.get("method") in {
            "Network.requestWillBeSent",
            "Network.responseReceived",
            "Network.loadingFailed",
            "Network.webSocketCreated",
            "Network.webSocketHandshakeResponseReceived",
            "Network.webSocketFrameError",
            "Network.webSocketFrameSent",
            "Network.webSocketFrameReceived",
            "Network.webSocketClosed",
        }:
            # Retain only the request path and transport outcome. Never log headers,
            # cookies, request bodies, or query strings from browser traffic.
            parameters = response.get("params", {})
            if not isinstance(parameters, dict):
                return
            request = parameters.get("request", {})
            url = request.get("url", "") if isinstance(request, dict) else ""
            parsed = urlsplit(url) if isinstance(url, str) else None
            path = parsed.path if parsed else ""
            request_id = parameters.get("requestId")
            event_method = response["method"]
            target_session = response.get("sessionId")
            connection_key = (
                f"{target_session}:{request_id}"
                if isinstance(target_session, str) and isinstance(request_id, str)
                else request_id
            )
            connection = (
                self.websocket_connections.get(connection_key)
                if isinstance(connection_key, str)
                else None
            )
            if isinstance(request_id, str):
                if event_method == "Network.webSocketCreated":
                    websocket_url = parameters.get("url", "")
                    parsed_url = (
                        urlsplit(websocket_url)
                        if isinstance(websocket_url, str)
                        else None
                    )
                    connection = {
                        "host": parsed_url.hostname if parsed_url else None,
                        "path": parsed_url.path if parsed_url else None,
                        "target_type": self.websocket_target_types.get(target_session, "page"),
                        "handshake_status": None,
                        "closed": False,
                        "frame_count": 0,
                        "frame_error": False,
                        "close_code": None,
                        "close_direction": None,
                        "close_reason_redacted": "not_observed",
                    }
                    self.websocket_connections[connection_key] = connection
                if connection is not None:
                    if event_method == "Network.webSocketHandshakeResponseReceived":
                        response_data = parameters.get("response", {})
                        if isinstance(response_data, dict):
                            connection["handshake_status"] = response_data.get("status")
                    elif event_method in {
                        "Network.webSocketFrameSent",
                        "Network.webSocketFrameReceived",
                    }:
                        connection["frame_count"] = int(connection["frame_count"]) + 1
                        frame = parameters.get("response", {})
                        payload = frame.get("payloadData") if isinstance(frame, dict) else None
                        opcode = frame.get("opcode") if isinstance(frame, dict) else None
                        if opcode == 8 and isinstance(payload, str) and connection.get("close_code") is None:
                            try:
                                close_payload = base64.b64decode(payload, validate=True)
                            except (ValueError, base64.binascii.Error):
                                close_payload = b""
                            if len(close_payload) >= 2:
                                connection["close_code"] = int.from_bytes(close_payload[:2], "big")
                                connection["close_direction"] = (
                                    "sent_by_browser"
                                    if event_method == "Network.webSocketFrameSent"
                                    else "received_by_browser"
                                )
                                connection["close_reason_redacted"] = (
                                    "present" if len(close_payload) > 2 else "absent"
                                )
                    elif event_method == "Network.webSocketClosed":
                        connection["closed"] = True
                    elif event_method == "Network.webSocketFrameError":
                        connection["frame_error"] = True
            if self.capture_navigation_network:
                navigation_event: dict[str, object] = {"event": event_method}
                if isinstance(request_id, str):
                    navigation_event["request_id"] = request_id
                if event_method == "Network.webSocketCreated":
                    websocket_url = parameters.get("url", "")
                    if isinstance(websocket_url, str):
                        parsed_url = urlsplit(websocket_url)
                        navigation_event["host"] = parsed_url.hostname
                        navigation_event["path"] = parsed_url.path
                if event_method == "Network.webSocketHandshakeResponseReceived":
                    response_data = parameters.get("response", {})
                    if isinstance(response_data, dict):
                        navigation_event["status"] = response_data.get("status")
                        self.websocket_handshakes.append(
                            {
                                "request_id": request_id,
                                "connection_key": connection_key,
                                "host": connection.get("host") if connection else None,
                                "path": connection.get("path") if connection else None,
                                "target_type": connection.get("target_type") if connection else None,
                                "status": response_data.get("status"),
                            }
                        )
                        if len(self.websocket_handshakes) > 20:
                            del self.websocket_handshakes[:-20]
                if event_method == "Network.webSocketFrameError":
                    navigation_event["error"] = True
                if event_method == "Network.requestWillBeSent" and isinstance(request, dict):
                    navigation_url = request.get("url", "")
                    if isinstance(navigation_url, str):
                        parsed_url = urlsplit(navigation_url)
                        navigation_event["host"] = parsed_url.hostname
                        navigation_event["path"] = parsed_url.path
                    navigation_event["http_method"] = request.get("method")
                response_data = parameters.get("response", {})
                if isinstance(response_data, dict):
                    navigation_event["status"] = response_data.get("status")
                    response_url = response_data.get("url")
                    if isinstance(response_url, str):
                        parsed_url = urlsplit(response_url)
                        navigation_event["host"] = parsed_url.hostname
                        navigation_event["path"] = parsed_url.path
                for name in ("errorText", "blockedReason", "corsErrorStatus"):
                    if name in parameters:
                        navigation_event[name] = parameters[name]
                self.navigation_events.append(navigation_event)
                if len(self.navigation_events) > 100:
                    del self.navigation_events[:-100]
            if (
                event_method == "Network.requestWillBeSent"
                and path == "/api/v1/openvscode/sessions"
                and isinstance(request_id, str)
            ):
                self.tracked_network_requests.add(request_id)
            if isinstance(request_id, str) and request_id in self.tracked_network_requests:
                event: dict[str, object] = {
                    "event": event_method,
                    "request_id": request_id,
                    "path": "/api/v1/openvscode/sessions",
                }
                if event_method == "Network.requestWillBeSent" and isinstance(request, dict):
                    event["http_method"] = request.get("method")
                response_data = parameters.get("response", {})
                if isinstance(response_data, dict):
                    event["status"] = response_data.get("status")
                for name in ("errorText", "blockedReason", "corsErrorStatus"):
                    if name in parameters:
                        event[name] = parameters[name]
                self.network_events.append(event)
                if event_method == "Network.loadingFailed":
                    self.tracked_network_requests.discard(request_id)

    def close(self) -> None:
        self.socket.close()


def sanitized_websocket_connections(
    connections: dict[str, dict[str, object]], expected_host: str
) -> list[dict[str, object]]:
    """Return lifecycle metadata without CDP IDs, session UUIDs, or payloads."""
    safe_connections: list[dict[str, object]] = []
    for connection in connections.values():
        host = connection.get("host")
        host_label = (
            "editor"
            if host == expected_host
            or (isinstance(host, str) and host.endswith(".editor.homekhelper.test"))
            else "dashboard"
            if host == "dashboard.homekhelper.test"
            else "other"
        )
        safe_connections.append(
            {
                "host": host_label,
                "path": connection.get("path"),
                "target_type": connection.get("target_type"),
                "status": connection.get("handshake_status"),
                "closed": connection.get("closed"),
                "frame_error": connection.get("frame_error"),
                "close_code": connection.get("close_code"),
                "close_direction": connection.get("close_direction"),
                "close_reason_redacted": connection.get("close_reason_redacted"),
                "termination": websocket_termination_kind(connection),
            }
        )
    return safe_connections


def websocket_termination_kind(connection: dict[str, object]) -> str:
    """Classify observed close frames separately from transport EOF/reset."""
    if connection.get("frame_error") is True:
        return "frame_error"
    direction = connection.get("close_direction")
    if connection.get("close_code") is not None:
        if direction == "received_by_browser":
            return "close_frame_received"
        if direction == "sent_by_browser":
            return "close_frame_sent_by_browser"
        return "close_frame_observed"
    if connection.get("closed") is True:
        return "transport_closed_without_close_frame"
    return "open"


def browser_origin(url: str) -> tuple[str, str, int] | None:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    return (scheme, parsed.hostname.casefold(), port or (443 if scheme == "https" else 80))


def select_page_target(pages: list[dict], expected_url: str) -> dict | None:
    """Select a DevTools page for the expected HTTP(S) origin."""
    expected_origin = browser_origin(expected_url)
    if expected_origin is None:
        raise ValueError("expected browser URL must be an absolute HTTP(S) URL")
    for page in pages:
        if (
            page.get("type") == "page"
            and browser_origin(str(page.get("url", ""))) == expected_origin
            and isinstance(page.get("webSocketDebuggerUrl"), str)
            and page["webSocketDebuggerUrl"].startswith("ws://")
        ):
            return page
    return None


def select_any_page_target(pages: list[dict]) -> dict | None:
    """Select an existing page target so callers can navigate it before using the page."""
    for page in pages:
        if (
            page.get("type") == "page"
            and isinstance(page.get("webSocketDebuggerUrl"), str)
            and page["webSocketDebuggerUrl"].startswith("ws://")
        ):
            return page
    return None


def extract_browser_websocket_url(stderr_text: str, expected_port: int) -> str | None:
    """Extract only a complete loopback DevTools listening line for the expected port."""
    pattern = re.compile(
        r"DevTools listening on (ws://127\.0\.0\.1:(\d+)/devtools/browser/[A-Za-z0-9_-]+)\s*"
    )
    for line in stderr_text.splitlines(keepends=True):
        if not line.endswith(("\n", "\r")):
            continue
        match = pattern.fullmatch(line.rstrip("\r\n"))
        if match and int(match.group(2)) == expected_port:
            return match.group(1)
    return None


def browser_websocket_url(port: int, stderr_path: Path, timeout: float = 10) -> str:
    """Wait for Chromium's owned stderr log to publish its browser-level WebSocket."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")
            websocket_url = extract_browser_websocket_url(stderr_text, port)
            if websocket_url:
                return websocket_url
        except OSError:
            pass
        if time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    raise RuntimeError(
        f"Chromium did not write a complete DevTools WebSocket line for port {port} "
        f"to {stderr_path} within {timeout:g}s"
    )


def create_page_target(
    port: int, expected_url: str, stderr_path: Path, timeout: float = 20
) -> dict:
    """Create a target through the browser-level DevTools protocol and verify its page target."""
    expected_origin = browser_origin(expected_url)
    if expected_origin is None:
        raise ValueError("expected browser URL must be an absolute HTTP(S) URL")
    deadline = time.monotonic() + timeout
    websocket_url = browser_websocket_url(port, stderr_path, timeout=min(10, timeout))
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("Chromium target creation deadline expired before WebSocket connection")
    browser = DevTools(websocket_url, connect_timeout=min(10, remaining))
    browser.socket.settimeout(min(10, remaining))
    try:
        result = browser.command("Target.createTarget", url=expected_url)
    finally:
        browser.close()
    target_id = result.get("targetId")
    if not isinstance(target_id, str) or not target_id:
        raise RuntimeError("Chromium Target.createTarget returned no target id")

    observed_urls: list[str] = []
    while time.monotonic() < deadline:
        try:
            request_timeout = min(3, max(0.1, deadline - time.monotonic()))
            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/json", timeout=request_timeout
            ) as response:
                pages = json.load(response)
            observed_urls = [
                str(page.get("url", ""))
                for page in pages
                if page.get("type") == "page" and page.get("id") == target_id
            ]
            target = next(
                (
                    page
                    for page in pages
                    if page.get("type") == "page"
                    and page.get("id") == target_id
                    and browser_origin(str(page.get("url", ""))) == expected_origin
                    and isinstance(page.get("webSocketDebuggerUrl"), str)
                    and page["webSocketDebuggerUrl"].startswith("ws://")
                ),
                None,
            )
            if target is not None:
                return target
        except (OSError, urllib.error.URLError, json.JSONDecodeError):
            pass
        time.sleep(0.05)
    raise RuntimeError(
        f"Chromium target {target_id} did not reach origin {expected_origin}; "
        f"observed target URLs: {observed_urls}"
    )


def page_websocket_url(
    port: int,
    expected_url: str | None = None,
    timeout: float = 10,
    stderr_path: Path | None = None,
) -> str:
    deadline = time.monotonic() + timeout
    observed_urls: list[str] = []
    while True:
        try:
            request_timeout = min(3, max(0.1, deadline - time.monotonic()))
            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/json", timeout=request_timeout
            ) as response:
                pages = json.load(response)
            observed_urls = [
                str(page.get("url", "")) for page in pages if page.get("type") == "page"
            ]
            page = select_page_target(pages, expected_url) if expected_url else None
            if page is None:
                # The browser may expose about:blank before it commits the command-line URL.
                # Reuse that single page; callers navigate it and verify the loaded origin.
                page = select_any_page_target(pages)
            if page is not None:
                return page["webSocketDebuggerUrl"]
        except (OSError, urllib.error.URLError, json.JSONDecodeError):
            pass
        if time.monotonic() >= deadline:
            if expected_url is not None and not observed_urls:
                # Chromium sometimes has a ready DevTools endpoint but no page target.
                # Create one through the browser WebSocket, then validate it before use.
                if stderr_path is None:
                    raise RuntimeError("cannot create a Chromium target without its stderr log path")
                return create_page_target(port, expected_url, stderr_path)["webSocketDebuggerUrl"]
            raise RuntimeError(
                f"Chromium did not expose a page target; observed URLs: {observed_urls}"
            )
        time.sleep(0.05)


def wait_for_page_ready(devtools: DevTools, expected_url: str, timeout: float = 15) -> None:
    """Wait until the selected DevTools page has committed and loaded the expected origin."""
    expected_origin = browser_origin(expected_url)
    if expected_origin is None:
        raise ValueError("expected browser URL must be an absolute HTTP(S) URL")
    deadline = time.monotonic() + timeout
    last_state: dict[str, str] = {}
    while time.monotonic() < deadline:
        try:
            last_state = json.loads(
                evaluate(
                    devtools,
                    "JSON.stringify({url: location.href, readyState: document.readyState})",
                )
            )
            if (
                browser_origin(last_state.get("url", "")) == expected_origin
                and last_state.get("readyState") == "complete"
            ):
                return
        except (RuntimeError, json.JSONDecodeError):
            # Navigation can destroy the old execution context between polling attempts.
            pass
        time.sleep(0.05)
    raise RuntimeError(
        f"Chromium page did not finish loading origin {expected_origin}; last state: {last_state}"
    )


def chromium_failure_details(process: subprocess.Popen, stderr_path: Path) -> str:
    try:
        stderr_tail = stderr_path.read_bytes()[-8192:].decode("utf-8", errors="replace")
    except OSError as error:
        stderr_tail = f"<could not read Chromium stderr: {error}>"
    return (
        f"Chromium pid={process.pid}, exit_code={process.poll()}, args={process.args!r}, "
        f"stderr_tail={stderr_tail!r}"
    )


def start_chromium(
    profile: Path,
    debug_port: int,
    url: str,
    *,
    chromium: str | None = None,
    environment: dict[str, str] | None = None,
) -> tuple[subprocess.Popen, Path]:
    profile.mkdir(mode=0o700, parents=True, exist_ok=True)
    arguments = [
        chromium or CHROMIUM,
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        f"--user-data-dir={profile}",
        "--remote-debugging-address=127.0.0.1",
        f"--remote-debugging-port={debug_port}",
        url,
    ]
    stderr_path = profile / "chromium-stderr.log"
    with stderr_path.open("wb") as stderr_file:
        process = subprocess.Popen(
            arguments,
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=stderr_file,
            start_new_session=True,
        )
    return process, stderr_path


def stop_chromium(process: subprocess.Popen) -> None:
    """Stop Chromium and its helpers before removing the profile they may still write."""
    process_group = process.pid
    try:
        os.killpg(process_group, signal.SIGTERM)
    except ProcessLookupError:
        pass

    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process_group, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()

    # Chromium can exit its browser process while utility/renderer children are still flushing
    # profile files. Wait briefly for the whole isolated group, then force-stop any survivor.
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        try:
            os.killpg(process_group, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    try:
        os.killpg(process_group, signal.SIGKILL)
    except ProcessLookupError:
        return


def cleanup_chromium_session(
    devtools: DevTools | None,
    process: subprocess.Popen,
    profiles: list[tuple[Path, str]],
    *,
    primary_error_active: bool,
) -> None:
    """Close the browser cleanly, reap its process group, then remove private profiles."""
    cleanup_errors: list[Exception] = []
    if devtools is not None:
        try:
            devtools.command("Browser.close")
        except Exception as error:
            # Chromium may close its WebSocket before returning the command result.
            cleanup_errors.append(error)
        try:
            devtools.close()
        except Exception as error:
            cleanup_errors.append(error)
    try:
        stop_chromium(process)
    except Exception as error:
        cleanup_errors.append(error)
    for profile, kind in profiles:
        try:
            cleanup_ui_temporary_directory(profile, kind)
        except Exception as error:
            cleanup_errors.append(error)

    if not cleanup_errors:
        return
    summary = "; ".join(str(error) for error in cleanup_errors)
    if primary_error_active:
        print(
            f"Chromium cleanup also failed after the primary browser-test error: {summary}",
            file=sys.stderr,
            flush=True,
        )
        return
    raise cleanup_errors[0]


def connect_browser(
    process: subprocess.Popen,
    debug_port: int,
    expected_url: str,
    stderr_path: Path,
    label: str,
) -> DevTools:
    try:
        websocket_url = page_websocket_url(
            debug_port,
            expected_url,
            stderr_path=stderr_path,
        )
        return DevTools(websocket_url)
    except Exception as error:
        details = chromium_failure_details(process, stderr_path)
        raise RuntimeError(f"{label}: {error}; {details}") from error


def navigate_browser(
    devtools: DevTools,
    process: subprocess.Popen,
    stderr_path: Path,
    expected_url: str,
) -> None:
    try:
        devtools.command("Page.navigate", url=expected_url)
        wait_for_page_ready(devtools, expected_url)
    except Exception as error:
        details = chromium_failure_details(process, stderr_path)
        raise RuntimeError(f"Chromium navigation failed: {error}; {details}") from error


def evaluate(devtools: DevTools, expression: str, *, timeout: float | None = None) -> str:
    previous_timeout = devtools.socket.gettimeout()
    if timeout is not None:
        devtools.socket.settimeout(timeout)
    try:
        result = devtools.command(
            "Runtime.evaluate",
            expression=expression,
            awaitPromise=True,
            returnByValue=True,
        )
    except TimeoutError as error:
        raise RuntimeError("DevTools Runtime.evaluate timed out") from error
    finally:
        if timeout is not None:
            devtools.socket.settimeout(previous_timeout)
    if "exceptionDetails" in result:
        details = result["exceptionDetails"]
        exception = details.get("exception", {})
        if isinstance(exception, dict):
            description = exception.get("description") or exception.get("value")
            if isinstance(description, str) and description:
                line = details.get("lineNumber")
                column = details.get("columnNumber")
                if isinstance(line, int) and 0 <= line < len(expression.splitlines()):
                    source_line = expression.splitlines()[line].strip()
                    location = f" at generated line {line + 1}, column {column + 1 if isinstance(column, int) else '?'}: {source_line}"
                    raise RuntimeError(description + location)
                raise RuntimeError(description)
        raise RuntimeError(details.get("text", "browser JavaScript failed"))
    detail = result["result"]
    if detail.get("subtype") == "error":
        raise RuntimeError(detail.get("description", "browser JavaScript failed"))
    return detail.get("value", "")


def stage_local_backup_for_ui(destination: str, version: str) -> Path:
    """Turn one just-created test version into a crash-orphan fixture inside the VM."""
    if not destination.startswith("browser-ui-recovery-data-"):
        raise RuntimeError("refusing to stage a backup outside the browser E2E fixture")
    if len(version) != 20 or not version.isascii() or not version.isdigit():
        raise RuntimeError("backup E2E returned an invalid version identifier")
    backup_root = Path(
        os.environ.get("HOMEKHELPER_UI_BACKUP_ROOT", "/var/lib/homekhelper/data/backups")
    )
    root = backup_root.resolve(strict=True)
    destination_path = root / destination
    destination_metadata = destination_path.lstat()
    if destination_path.is_symlink() or not stat.S_ISDIR(destination_metadata.st_mode):
        raise RuntimeError("browser E2E destination is not a real backup directory")
    if destination_path.resolve(strict=True).parent != root:
        raise RuntimeError("browser E2E destination escaped the managed backup root")
    source = destination_path / version
    staged = destination_path / f".{version}.staging"
    source_metadata = source.lstat()
    if source.is_symlink() or not stat.S_ISDIR(source_metadata.st_mode):
        raise RuntimeError("completed browser E2E backup is not a real directory")
    if staged.exists() or staged.is_symlink():
        raise RuntimeError("browser E2E staging path already exists")
    os.rename(source, staged)
    return destination_path


def remove_local_backup_e2e_destination(destination: str) -> None:
    """Remove only the unique backup directory created by this browser scenario."""
    if not destination.startswith("browser-ui-recovery-data-"):
        raise RuntimeError("refusing to clean a backup outside the browser E2E fixture")
    backup_root = Path(
        os.environ.get("HOMEKHELPER_UI_BACKUP_ROOT", "/var/lib/homekhelper/data/backups")
    )
    if not backup_root.exists():
        return
    root = backup_root.resolve(strict=True)
    destination_path = root / destination
    if not destination_path.exists() and not destination_path.is_symlink():
        return
    if destination_path.is_symlink() or not destination_path.is_dir():
        raise RuntimeError("refusing to remove a non-directory browser E2E destination")
    if destination_path.resolve(strict=True).parent != root:
        raise RuntimeError("browser E2E cleanup path escaped the managed backup root")
    shutil.rmtree(destination_path)


def verify_restricted_apps_workspace(
    password: str,
    expected_file_read: int = 200,
    expected_app_open: int = 200,
) -> dict[str, object]:
    """Open a second, clean browser profile as the account configured by the admin UI.

    This deliberately does not reuse the administrator's cookie.  It proves the UI quick-access
    path grants the Apps workspace and exposes only the specifically allowed launchers.
    """
    profile = create_ui_temporary_directory("restricted")
    reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    reservation.bind(("127.0.0.1", DEBUG_PORT))
    debug_port = reservation.getsockname()[1]
    reservation.close()
    process, browser_stderr = start_chromium(profile, debug_port, BASE_URL)
    devtools: DevTools | None = None
    try:
        devtools = connect_browser(
            process,
            debug_port,
            BASE_URL,
            browser_stderr,
            "restricted-user Chromium DevTools endpoint did not start",
        )
        # Headless Chromium may initially expose chrome://newtab even when the URL was supplied
        # on its command line. Navigate explicitly before issuing relative API requests.
        devtools.command("Page.enable")
        navigate_browser(devtools, process, browser_stderr, BASE_URL)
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
        navigate_browser(devtools, process, browser_stderr, BASE_URL)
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
                      if (names.includes('Browser E2E Access') && names.includes('Browser E2E User Access')) break;
                      await delay(50);
                    }
                    const csrf = sessionStorage.getItem('__homekhelperTestCsrf');
                    const request = (operation, input) => fetch(`/api/v1/plugins/files.core/operations/${operation}`, {
                      method: 'POST',
                      headers: {'content-type': 'application/json', 'x-csrf-token': csrf},
                      body: JSON.stringify(input)
                    });
                    const listed = await fetch('/api/v1/plugins/apps.core/operations/list', {
                      method: 'POST', headers: {'content-type': 'application/json', 'x-csrf-token': csrf}, body: '{}'
                    });
                    const apps = listed.ok ? await listed.json() : [];
                    const appOpenAllowed = await fetch('/api/v1/plugins/apps.core/operations/resolve_open', {
                      method: 'POST',
                      headers: {'content-type': 'application/json', 'x-csrf-token': csrf},
                      body: JSON.stringify({id: 'browser-e2e-access'})
                    });
                    const appOpenDenied = await fetch('/api/v1/plugins/apps.core/operations/resolve_open', {
                      method: 'POST',
                      headers: {'content-type': 'application/json', 'x-csrf-token': csrf},
                      body: JSON.stringify({id: 'browser-e2e-user-access'})
                    });
                    const fileRead = await request('read_text', {path: 'browser-e2e-acl-note.txt'});
                    const fileReadBody = fileRead.ok ? await fileRead.json() : null;
                    const privateRead = await request('read_text', {path: 'browser-e2e-private.txt'});
                    const folderRead = await request('read_text', {
                      path: 'browser-e2e-acl-folder/inherited-note.txt'
                    });
                    const folderReadBody = folderRead.ok ? await folderRead.json() : null;
                    const fileWrite = await request('write_text', {
                      path: 'browser-e2e-acl-note.txt', content: 'unauthorized overwrite'
                    });
                    const users = await fetch('/api/v1/users');
                    const mutation = await fetch('/api/v1/plugins/apps.core/operations/upsert', {
                      method: 'POST', headers: {'content-type': 'application/json', 'x-csrf-token': sessionStorage.getItem('__homekhelperTestCsrf')},
                      body: JSON.stringify({id: 'browser-e2e-access', name: 'Attempted mutation', url: 'https://example.invalid', enabled: true})
                    });
                    const selfPromotion = await fetch('/api/v1/users/browser-e2e-user', {
                      method: 'PATCH',
                      headers: {'content-type': 'application/json', 'x-csrf-token': sessionStorage.getItem('__homekhelperTestCsrf')},
                      body: JSON.stringify({administrator: true})
                    });
                    const selfAclGrant = await fetch('/api/v1/policy/rules', {
                      method: 'POST',
                      headers: {'content-type': 'application/json', 'x-csrf-token': sessionStorage.getItem('__homekhelperTestCsrf')},
                      body: JSON.stringify({
                        id: 'browser-e2e-self-escalation', priority: 200,
                        subject: {user: 'browser-e2e-user'}, resource: 'file:/browser-e2e-private.txt',
                        action: 'files.read', effect: 'allow'
                      })
                    });
                    const currentSession = await fetch('/api/v1/auth/session').then(response => response.json());
                    const names = [...document.querySelectorAll('#apps .app-name')]
                      .map(node => node.textContent.trim());
                    return JSON.stringify({
                      listed: listed.status,
                      visible: apps.map(app => app.id).sort(),
                      cards: names.sort(),
                      appOpenAllowed: appOpenAllowed.status,
                      appOpenDenied: appOpenDenied.status,
                      fileRead: fileRead.status,
                      fileContent: fileReadBody?.content || null,
                      privateRead: privateRead.status,
                      folderRead: folderRead.status,
                      folderContent: folderReadBody?.content || null,
                      fileWrite: fileWrite.status,
                      users: users.status,
                      mutation: mutation.status,
                      selfPromotion: selfPromotion.status,
                      selfAclGrant: selfAclGrant.status,
                      remainsNonAdmin: !currentSession.subject?.roles?.includes('administrator'),
                      addHidden: document.querySelector('[data-action="add-app"]').hidden
                    });
                })()""",
            )
        )
        expected = {
            "listed": 200,
            "visible": ["browser-e2e-access", "browser-e2e-user-access"],
            "cards": ["Browser E2E Access", "Browser E2E User Access"],
            "appOpenAllowed": expected_app_open,
            "appOpenDenied": 403,
            "fileRead": expected_file_read,
            "fileContent": "file ACL granted" if expected_file_read == 200 else None,
            "privateRead": 403,
            "folderRead": 200,
            "folderContent": "inherited group ACL",
            "fileWrite": 403,
            "users": 403,
            "mutation": 403,
            "selfPromotion": 403,
            "selfAclGrant": 403,
            "remainsNonAdmin": True,
            "addHidden": True,
        }
        if result != expected:
            raise RuntimeError(f"restricted Apps workspace flow failed: {result}")
        return result
    finally:
        cleanup_chromium_session(
            devtools,
            process,
            [(profile, "restricted")],
            primary_error_active=sys.exc_info()[0] is not None,
        )


def main() -> None:
    password = os.environ["HOMEKHELPER_UI_PASSWORD"]
    profile = create_ui_temporary_directory("browser")
    archive_download_directory = create_ui_temporary_directory("archive")
    reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    reservation.bind(("127.0.0.1", DEBUG_PORT))
    debug_port = reservation.getsockname()[1]
    reservation.close()
    process, browser_stderr = start_chromium(profile, debug_port, BASE_URL)
    devtools: DevTools | None = None
    try:
        devtools = connect_browser(
            process,
            debug_port,
            BASE_URL,
            browser_stderr,
            "Chromium DevTools endpoint did not start",
        )
        devtools.capture_navigation_network = True
        devtools.command("Page.enable")
        devtools.command("Network.enable")
        devtools.command(
            "Page.setDownloadBehavior",
            behavior="allow",
            downloadPath=str(archive_download_directory),
        )
        navigate_browser(devtools, process, browser_stderr, BASE_URL)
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
            raise RuntimeError(
                "browser login did not establish a CSRF-bound session "
                f"(HTTP {result['login']}, CSRF token: {result['csrf']})"
            )
        failures = [item for item in result["statuses"] if item[1] != 200]
        if failures:
            raise RuntimeError(f"authenticated browser XHR failed: {failures}")
        if not result["body"].strip():
            raise RuntimeError("browser rendered an empty HomeKhelper page")
        navigate_browser(devtools, process, browser_stderr, BASE_URL)
        evaluate(
            devtools,
            """(async () => {
                const activeSession = await fetch('/api/v1/auth/session').then(response => response.json());
                const csrf = sessionStorage.getItem('homekhelper.csrf') || activeSession.csrf_token;
                if (!csrf) throw new Error('authenticated browser fixture cleanup has no CSRF token');
                const request = (url, options = {}) => fetch(url, {
                  ...options, credentials: 'same-origin',
                  headers: {'x-csrf-token': csrf, ...(options.headers || {})}
                });
                const rulesResponse = await request('/api/v1/policy/rules');
                const rules = rulesResponse.ok ? await rulesResponse.json() : [];
                await Promise.all(rules.filter(rule => rule.id.startsWith('browser-e2e-'))
                  .map(rule => request(`/api/v1/policy/rules/${encodeURIComponent(rule.id)}`, {method: 'DELETE'})));
                for (const [url, body] of [
                  ['/api/v1/plugins/apps.core/operations/remove', {id: 'browser-e2e-access'}],
                  ['/api/v1/plugins/apps.core/operations/remove', {id: 'browser-e2e-user-access'}],
                  ['/api/v1/plugins/apps.core/operations/remove', {id: 'browser-e2e'}],
                  ['/api/v1/plugins/apps.core/operations/remove_catalog', {id: 'browser-e2e-catalog'}],
                  ['/api/v1/plugins/apps.core/operations/remove_catalog', {id: 'browser-e2e'}],
                  ['/api/v1/plugins/apps.core/operations/remove_stack', {id: 'browser-e2e-stack'}],
                  ['/api/v1/plugins/files.core/operations/remove', {path: 'browser-e2e-acl-folder/inherited-note.txt'}],
                  ['/api/v1/plugins/files.core/operations/remove', {path: 'browser-e2e-acl-folder'}],
                  ['/api/v1/plugins/files.core/operations/remove', {path: 'browser-e2e-archive-folder/archive-note.txt'}],
                  ['/api/v1/plugins/files.core/operations/remove', {path: 'browser-e2e-archive-folder'}],
                  ['/api/v1/plugins/files.core/operations/remove', {path: 'browser-e2e-archive-folder.zip'}],
                  ['/api/v1/plugins/files.core/operations/remove', {path: 'browser-e2e-acl-note.txt'}],
                  ['/api/v1/plugins/files.core/operations/remove', {path: 'browser-e2e-private.txt'}],
                ]) {
                  await request(url, {
                    method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(body)
                  });
                }
                const [usersBeforeDelete, groupsBeforeDelete] = await Promise.all([
                  request('/api/v1/users').then(response => response.json()),
                  request('/api/v1/groups').then(response => response.json()),
                ]);
                if (usersBeforeDelete.some(user => user.username === 'browser-e2e-user')) {
                  const response = await request('/api/v1/users/browser-e2e-user', {method: 'DELETE'});
                  if (!response.ok) throw new Error(`could not remove old browser-e2e user fixture: HTTP ${response.status}`);
                }
                if (groupsBeforeDelete.some(group => group.name === 'browser-e2e-group')) {
                  const response = await request('/api/v1/groups/browser-e2e-group', {method: 'DELETE'});
                  if (!response.ok) throw new Error(`could not remove old browser-e2e group fixture: HTTP ${response.status}`);
                }
                const [usersAfterDelete, groupsAfterDelete] = await Promise.all([
                  request('/api/v1/users').then(response => response.json()),
                  request('/api/v1/groups').then(response => response.json()),
                ]);
                if (usersAfterDelete.some(user => user.username === 'browser-e2e-user')
                    || groupsAfterDelete.some(group => group.name === 'browser-e2e-group')) {
                  throw new Error('browser-e2e user/group fixtures remained after pre-run cleanup');
                }
            })()""",
        )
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
                    document.querySelector('[data-action="settings"]').click();
                    await delay(350);
                    document.querySelector('[data-settings-tab="users"]').click();
                    const waitForUserActions = async (timeout = 5000) => {
                      const deadline = Date.now() + timeout;
                      while (Date.now() < deadline) {
                        const panel = document.querySelector('#settings-users');
                        const row = document.querySelector('#server-users .setting-row');
                        const actions = row?.querySelector('.setting-row-actions');
                        const buttons = actions ? [...actions.querySelectorAll('button')] : [];
                        if (!panel?.hidden && row && actions && buttons.length >= 4
                          && buttons.every(button => button.getBoundingClientRect().height >= 44)) {
                          return {row, actions, buttons};
                        }
                        await delay(50);
                      }
                      const row = document.querySelector('#server-users .setting-row');
                      const actions = row?.querySelector('.setting-row-actions');
                      return {
                        row,
                        actions,
                        buttons: actions ? [...actions.querySelectorAll('button')] : [],
                      };
                    };
                    const targets = await waitForUserActions();
                    const {row: userRow, actions: userActions, buttons: userButtons} = targets;
                    const actionHeights = userButtons.map(button => button.getBoundingClientRect().height);
                    const mobileAdminOverflow = userActions
                      ? userActions.scrollWidth > userActions.clientWidth + 1 : null;
                    const mobileAdminTargets = Boolean(userRow && userActions && userButtons.length >= 4)
                      && !mobileAdminOverflow
                      && actionHeights.every(height => height >= 44);
                    document.querySelector('#server-settings-dialog').close();
                    return JSON.stringify({
                      mobileBar,
                      paletteAccessible,
                      tabKeyboard,
                      mobileAdminTargets,
                      ...(!mobileAdminTargets ? {
                        mobileAdminDiagnostic: {
                          rowPresent: Boolean(userRow),
                          actionsPresent: Boolean(userActions),
                          buttonCount: userButtons.length,
                          actionHeights,
                          actionsWidth: userActions?.clientWidth ?? null,
                          actionsScrollWidth: userActions?.scrollWidth ?? null,
                        },
                      } : {}),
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
            "mobileAdminTargets": True,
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
                    files.checked = true;
                    files.dispatchEvent(new Event('change', {bubbles: true}));
                    await delay(350);
                    customize.close();
                    document.querySelector('[data-action="settings"]').click();
                    await delay(350);
                    const settings = document.querySelector('#server-settings-dialog');
                    const settingsLoaded = settings.open && document.querySelector('#server-settings').textContent.includes('Platform');
                    const settingsTab = name => document.querySelector(`[data-settings-tab="${name}"]`);
                    settingsTab('apps').click();
                    await waitFor(
                      () => !document.querySelector('#settings-apps').hidden
                        && document.querySelector('#server-apps').textContent.includes('Application administration'),
                      'Application administration settings',
                    );
                    const appsSettingsLoaded = !document.querySelector('#settings-apps').hidden
                      && document.querySelector('#server-apps').textContent.includes('Application administration');
                    settingsTab('network').click();
                    await waitFor(
                      () => !document.querySelector('#settings-network').hidden
                        && document.querySelector('#server-network').textContent.includes('Network and node providers'),
                      'Network and node provider settings',
                    );
                    const networkSettingsLoaded = !document.querySelector('#settings-network').hidden
                      && document.querySelector('#server-network').textContent.includes('Network and node providers');
                    const button = (root, text) => [...root.querySelectorAll('button')]
                      .find(candidate => candidate.textContent.trim() === text);
                    settingsTab('groups').click();
                    await waitFor(
                      () => button(document.querySelector('#server-groups'), '+ Create group'),
                      'Group management controls',
                    );
                    button(document.querySelector('#server-groups'), '+ Create group').click();
                    const groupForm = document.querySelector('#create-group-form');
                    groupForm.elements.name.value = 'browser-e2e-group';
                    groupForm.elements.display_name.value = 'Browser E2E Group';
                    const groupCreateFetch = window.fetch;
                    let groupCreateResponseLost = false;
                    window.fetch = async (input, init = {}) => {
                      const response = await groupCreateFetch.call(window, input, init);
                      if (!groupCreateResponseLost && input === '/api/v1/groups'
                        && init.method === 'POST' && response.ok) {
                        groupCreateResponseLost = true;
                        throw new TypeError('simulated lost group-create response after commit');
                      }
                      return response;
                    };
                    try {
                      groupForm.requestSubmit();
                      await waitFor(
                        () => [...document.querySelectorAll('#server-groups .setting-row')]
                          .some(row => row.textContent.includes('browser-e2e-group')),
                        'Created group after a lost POST response',
                      );
                    } finally {
                      window.fetch = groupCreateFetch;
                    }
                    const groupCreateResponseRecovery = groupCreateResponseLost
                      && !document.querySelector('#create-group-dialog').open
                      && document.querySelector('#create-group-error').hidden
                      && (await fetch('/api/v1/groups').then(response => response.json()))
                        .filter(group => group.name === 'browser-e2e-group').length === 1;
                    settingsTab('users').click();
                    await waitFor(
                      () => button(document.querySelector('#server-users'), '+ Create user'),
                      'User management controls',
                    );
                    button(document.querySelector('#server-users'), '+ Create user').click();
                    const userForm = document.querySelector('#create-user-form');
                    userForm.elements.username.value = 'browser-e2e-user';
                    userForm.elements.display_name.value = 'Browser E2E User';
                    userForm.elements.password.value = 'browser e2e secure password';
                    userForm.elements.password_confirmation.value = 'browser e2e secure password';
                    const userCreateFetch = window.fetch;
                    let userCreateResponseLost = false;
                    window.fetch = async (input, init = {}) => {
                      const response = await userCreateFetch.call(window, input, init);
                      if (!userCreateResponseLost && input === '/api/v1/users'
                        && init.method === 'POST' && response.ok) {
                        userCreateResponseLost = true;
                        throw new TypeError('simulated lost user-create response after commit');
                      }
                      return response;
                    };
                    try {
                      userForm.requestSubmit();
                      await waitFor(
                        () => [...document.querySelectorAll('#server-users .setting-row')]
                          .some(row => row.textContent.includes('browser-e2e-user')),
                        'Created user after a lost POST response',
                      );
                    } finally {
                      window.fetch = userCreateFetch;
                    }
                    const userCreateResponseRecovery = userCreateResponseLost
                      && !document.querySelector('#create-user-dialog').open
                      && document.querySelector('#create-user-error').hidden
                      && (await fetch('/api/v1/users').then(response => response.json()))
                        .filter(user => user.username === 'browser-e2e-user').length === 1;
                    const browserUserRow = () => [...document.querySelectorAll('#server-users .setting-row')]
                      .find(row => row.dataset.username === 'browser-e2e-user');
                    window.confirm = () => true;
                    let administratorButton = [...browserUserRow().querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Make administrator');
                    if (!administratorButton) throw new Error('Administrator promotion action did not render');
                    administratorButton.click();
                    await waitFor(
                      () => [...(browserUserRow()?.querySelectorAll('button') || [])]
                        .some(button => button.textContent.trim() === 'Remove administrator'),
                      'Promoted administrator role',
                    );
                    const rolePromotionSaved = browserUserRow().getAttribute('aria-label').includes('administrator');
                    administratorButton = [...browserUserRow().querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Remove administrator');
                    if (!administratorButton) throw new Error('Administrator demotion action did not render');
                    administratorButton.click();
                    await waitFor(
                      () => [...(browserUserRow()?.querySelectorAll('button') || [])]
                        .some(button => button.textContent.trim() === 'Make administrator'),
                      'Demoted administrator role',
                    );
                    const roleDemotionSaved = !browserUserRow().getAttribute('aria-label').includes('administrator');
                    const directoryBeforeLastAdminCheck = await fetch('/api/v1/users').then(response => response.json());
                    const enabledAdministrators = directoryBeforeLastAdminCheck
                      .filter(user => user.enabled && user.roles.includes('administrator'));
                    const activeSession = await fetch('/api/v1/auth/session').then(response => response.json());
                    if (enabledAdministrators.length !== 1
                      || enabledAdministrators[0].username !== activeSession.subject?.username) {
                      throw new Error('Last-admin browser check requires the signed-in account to be the sole enabled administrator');
                    }
                    const currentAdminRow = [...document.querySelectorAll('#server-users .setting-row')]
                      .find(row => row.dataset.username === activeSession.subject.username);
                    const removeLastAdmin = currentAdminRow && [...currentAdminRow.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Remove administrator');
                    if (!removeLastAdmin) throw new Error('Last administrator action did not render');
                    const originalFetch = window.fetch;
                    let finalAdminResponseStatus = null;
                    window.fetch = async (input, init = {}) => {
                      const response = await originalFetch.call(window, input, init);
                      if (input === `/api/v1/users/${encodeURIComponent(activeSession.subject.username)}`
                        && init.method === 'PATCH'
                        && JSON.parse(init.body || '{}').administrator === false) {
                        finalAdminResponseStatus = response.status;
                      }
                      return response;
                    };
                    removeLastAdmin.click();
                    await waitFor(
                      () => finalAdminResponseStatus !== null,
                      'final administrator update response',
                    );
                    window.fetch = originalFetch;
                    const currentAdminAfterAttempt = (await fetch('/api/v1/users').then(response => response.json()))
                      .find(user => user.username === activeSession.subject.username);
                    const finalAdminProtection = finalAdminResponseStatus === 400
                      && currentAdminAfterAttempt?.enabled
                      && currentAdminAfterAttempt.roles.includes('administrator')
                      && (await fetch('/api/v1/auth/session')).status === 200
                      && [...(currentAdminRow?.querySelectorAll('button') || [])]
                        .some(button => button.textContent.trim() === 'Remove administrator');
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
                    passwordForm.elements.password_confirmation.value = 'browser e2e reset password';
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
                    if (!membershipSaved) throw new Error('User membership in the access group did not persist');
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
                    const accessUserAppSaved = await request('/api/v1/plugins/apps.core/operations/upsert', {
                      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({
                        id: 'browser-e2e-user-access', name: 'Browser E2E User Access',
                        url: 'https://user-access.example.invalid', embed_url: null, icon: null, enabled: true
                      })
                    });
                    const officeBase64 = '__OFFICE_FIXTURE_BASE64__';
                    let officeBase64RoundTrip = false;
                    try { officeBase64RoundTrip = btoa(atob(officeBase64)) === officeBase64; } catch {}
                    const fileFixtures = await Promise.all([
                      request('/api/v1/plugins/files.core/operations/write_text', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({path: 'browser-e2e-acl-note.txt', content: 'file ACL granted'})
                      }),
                      request('/api/v1/plugins/files.core/operations/write_text', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({path: 'browser-e2e-private.txt', content: 'private fixture'})
                      }),
                      request('/api/v1/plugins/files.core/operations/write_text', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({
                          path: 'browser-e2e-preview.pdf',
                          content: '%PDF-1.4\\n1 0 obj\\n<< /Type /Catalog >>\\nendobj\\n%%EOF\\n'
                        })
                      }),
                      request('/api/v1/plugins/files.core/operations/write_text', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({
                          path: 'browser-e2e-report.csv',
                          content: 'Name,Note\\nAda,accessible cell\\n'
                        })
                      }),
                      request('/api/v1/plugins/files.core/operations/write_binary', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({
                          path: 'browser-e2e-word.docx',
                          base64: officeBase64
                        })
                      })
                    ]);
                    if (fileFixtures.some(response => response.status !== 200)) {
                      const failures = await Promise.all(fileFixtures
                        .filter(response => response.status !== 200)
                        .map(async response => `${response.status}: ${(await response.clone().text()).slice(0, 512)}`));
                      throw new Error(`Could not create managed-file ACL fixtures: ${failures.join('; ')} (office base64 length ${officeBase64.length}, browser round-trip ${officeBase64RoundTrip})`);
                    }
                    const aclFolder = await request('/api/v1/plugins/files.core/operations/mkdir', {
                      method: 'POST', headers: {'content-type': 'application/json'},
                      body: JSON.stringify({path: 'browser-e2e-acl-folder'})
                    });
                    const inheritedFile = aclFolder.status === 200
                      ? await request('/api/v1/plugins/files.core/operations/write_text', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({
                          path: 'browser-e2e-acl-folder/inherited-note.txt', content: 'inherited group ACL'
                        })
                      })
                      : aclFolder;
                    if (aclFolder.status !== 200 || inheritedFile.status !== 200) {
                      throw new Error(`Could not create inherited ACL fixture: ${aclFolder.status}/${inheritedFile.status}`);
                    }
                    const archiveFolder = await request('/api/v1/plugins/files.core/operations/mkdir', {
                      method: 'POST', headers: {'content-type': 'application/json'},
                      body: JSON.stringify({path: 'browser-e2e-archive-folder'})
                    });
                    const archiveNote = archiveFolder.status === 200
                      ? await request('/api/v1/plugins/files.core/operations/write_text', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({
                          path: 'browser-e2e-archive-folder/archive-note.txt',
                          content: 'archive browser e2e content'
                        })
                      })
                      : archiveFolder;
                    if (archiveFolder.status !== 200 || archiveNote.status !== 200) {
                      throw new Error(`Could not create archive UI fixture: ${archiveFolder.status}/${archiveNote.status}`);
                    }
                    // `app.js` is an ES module, so its internal refresh function is not a
                    // DevTools global. Exercise the visible control instead, exactly as an
                    // administrator would after adding a launcher.
                    document.querySelector('#refresh').click();
                    await delay(350);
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
                    if (![...subject.options].some(option => option.value === 'group:browser-e2e-group')) {
                      throw new Error('Apps quick access did not offer the assigned group');
                    }
                    subject.value = 'group:browser-e2e-group';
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
                        && rule.action === 'plugin.view' && rule.subject?.group === 'browser-e2e-group');
                      if (appsWorkspaceRuleSaved) break;
                      await delay(50);
                    }
                    if (!appsWorkspaceRuleSaved) throw new Error('Apps workspace access rule was not saved');
                    await waitFor(
                      () => !document.querySelector('#create-acl-rule-dialog').open,
                      'group app ACL save to finish',
                    );
                    const refreshedAccessCard = [...document.querySelectorAll('#server-acl .access-card')]
                      .find(card => card.querySelector('h3')?.textContent === 'Apps');
                    const userSubject = refreshedAccessCard?.closest('#server-acl').querySelector('.access-subject');
                    const userResource = refreshedAccessCard?.querySelector('select');
                    const userAllow = [...(refreshedAccessCard?.querySelectorAll('button') || [])]
                      .find(candidate => candidate.textContent.trim() === 'Allow');
                    if (!refreshedAccessCard || !userSubject || !userResource || !userAllow) {
                      throw new Error('Apps quick access did not refresh after saving group access');
                    }
                    userSubject.value = 'user:browser-e2e-user';
                    userResource.value = [...userResource.options]
                      .find(option => JSON.parse(option.value).resource === 'app:browser-e2e-user-access')?.value;
                    if (!userResource.value) throw new Error('Per-user app visibility option did not render');
                    userAllow.click();
                    if (ruleForm.elements.resource.value !== 'app:browser-e2e-user-access'
                      || ruleForm.elements.subject_kind.value !== 'user'
                      || ruleForm.elements.subject_value.value !== 'browser-e2e-user') {
                      throw new Error('Apps quick access did not prepare the per-user visibility rule');
                    }
                    ruleForm.requestSubmit();
                    let userAppRulesSaved = false;
                    for (let attempt = 0; attempt < 40; attempt += 1) {
                      const currentRules = await fetch('/api/v1/policy/rules').then(response => response.json());
                      userAppRulesSaved = currentRules.some(rule => rule.resource === 'app:browser-e2e-user-access'
                        && rule.action === 'app.view' && rule.subject?.user === 'browser-e2e-user')
                        && currentRules.some(rule => rule.resource === 'plugin:apps.core'
                          && rule.action === 'plugin.view' && rule.subject?.user === 'browser-e2e-user');
                      if (userAppRulesSaved) break;
                      await delay(50);
                    }
                    if (!userAppRulesSaved) throw new Error('Per-user app/workspace visibility rules were not saved');
                    await waitFor(
                      () => !document.querySelector('#create-acl-rule-dialog').open,
                      'per-user app ACL save to finish',
                    );
                    // Visibility and opening are separate ACL actions. Create the explicit
                    // app.open grant through the ordinary ACL editor; the second launcher above
                    // intentionally receives only app.view so the restricted session must get
                    // 403 when resolving its launch URL.
                    document.querySelector('[data-settings-tab="access"]').click();
                    const createRule = [...document.querySelectorAll('#server-acl button')]
                      .find(button => button.textContent.trim() === '+ Create rule');
                    if (!createRule) throw new Error('App launch ACL editor action did not render');
                    createRule.click();
                    const openRuleForm = document.querySelector('#create-acl-rule-form');
                    openRuleForm.elements.id.value = 'browser-e2e-access-open';
                    openRuleForm.elements.priority.value = '100';
                    openRuleForm.elements.subject_kind.value = 'group';
                    openRuleForm.elements.subject_value.value = 'browser-e2e-group';
                    openRuleForm.elements.resource.value = 'app:browser-e2e-access';
                    openRuleForm.elements.action.value = 'app.open';
                    openRuleForm.elements.effect.value = 'allow';
                    openRuleForm.requestSubmit();
                    let appOpenRuleSaved = false;
                    for (let attempt = 0; attempt < 40; attempt += 1) {
                      const currentRules = await fetch('/api/v1/policy/rules').then(response => response.json());
                      appOpenRuleSaved = currentRules.some(rule => rule.id === 'browser-e2e-access-open'
                        && rule.resource === 'app:browser-e2e-access' && rule.action === 'app.open'
                        && rule.effect === 'allow' && rule.subject?.group === 'browser-e2e-group');
                      if (appOpenRuleSaved) break;
                      await delay(50);
                    }
                    if (!appOpenRuleSaved) throw new Error('Explicit app.open group ACL was not saved');
                    await waitFor(
                      () => !document.querySelector('#create-acl-rule-dialog').open,
                      'app.open ACL save to finish',
                    );
                    const [users, groups, rules] = await Promise.all([
                      fetch('/api/v1/users').then(response => response.json()),
                      fetch('/api/v1/groups').then(response => response.json()),
                      fetch('/api/v1/policy/rules').then(response => response.json()),
                    ]);
                    const adminFlow = appsSettingsLoaded && networkSettingsLoaded && resetPasswordResult.status === 200
                      && rolePromotionSaved && roleDemotionSaved && finalAdminProtection && membershipSaved
                      && groupCreateResponseRecovery && userCreateResponseRecovery
                      && users.some(user => user.username === 'browser-e2e-user')
                      && groups.some(group => group.name === 'browser-e2e-group')
                      && accessAppSaved.status === 200
                      && accessUserAppSaved.status === 200
                      && rules.some(rule => rule.resource === 'app:browser-e2e-access'
                        && rule.action === 'app.view' && rule.subject?.group === 'browser-e2e-group')
                      && rules.some(rule => rule.resource === 'app:browser-e2e-access'
                        && rule.action === 'app.open' && rule.subject?.group === 'browser-e2e-group')
                      && rules.some(rule => rule.resource === 'plugin:apps.core'
                        && rule.action === 'plugin.view' && rule.subject?.group === 'browser-e2e-group')
                      && rules.some(rule => rule.resource === 'app:browser-e2e-user-access'
                        && rule.action === 'app.view' && rule.subject?.user === 'browser-e2e-user')
                      && rules.some(rule => rule.resource === 'plugin:apps.core'
                        && rule.action === 'plugin.view' && rule.subject?.user === 'browser-e2e-user');
                    const adminFlowDiagnostic = {
                      appsSettingsLoaded,
                      networkSettingsLoaded,
                      resetPasswordStatus: resetPasswordResult.status,
                      rolePromotionSaved,
                      roleDemotionSaved,
                      finalAdminProtection,
                      membershipSaved,
                      groupCreateResponseRecovery,
                      userCreateResponseRecovery,
                      accessAppSavedStatus: accessAppSaved.status,
                      accessUserAppSavedStatus: accessUserAppSaved.status,
                      groupAppViewRule: rules.some(rule => rule.resource === 'app:browser-e2e-access'
                        && rule.action === 'app.view' && rule.subject?.group === 'browser-e2e-group'),
                      groupAppOpenRule: rules.some(rule => rule.resource === 'app:browser-e2e-access'
                        && rule.action === 'app.open' && rule.subject?.group === 'browser-e2e-group'),
                      groupWorkspaceRule: rules.some(rule => rule.resource === 'plugin:apps.core'
                        && rule.action === 'plugin.view' && rule.subject?.group === 'browser-e2e-group'),
                      userAppViewRule: rules.some(rule => rule.resource === 'app:browser-e2e-user-access'
                        && rule.action === 'app.view' && rule.subject?.user === 'browser-e2e-user'),
                      userWorkspaceRule: rules.some(rule => rule.resource === 'plugin:apps.core'
                        && rule.action === 'plugin.view' && rule.subject?.user === 'browser-e2e-user'),
                    };
                    settings.close();
                    document.querySelector('[data-action="add-app"]').click();
                    const form = document.querySelector('#add-app-form');
                    form.elements.id.value = 'browser-e2e';
                    form.elements.name.value = 'Browser E2E';
                    form.elements.url.value = 'https://example.invalid';
                    form.elements.embed_url.value = 'https://example.invalid/embed';
                    form.requestSubmit();
                    const appSaveDeadline = Date.now() + 10000;
                    let appListStatus = null;
                    let appListError = null;
                    let appEntry = null;
                    let appCard = null;
                    let embed = null;
                    while (Date.now() < appSaveDeadline) {
                      try {
                        const listedApps = await request('/api/v1/plugins/apps.core/operations/list', {
                          method: 'POST',
                          headers: {'content-type': 'application/json'},
                          body: '{}',
                        });
                        appListStatus = listedApps.status;
                        if (!listedApps.ok) {
                          appListError = (await listedApps.text()).slice(0, 500);
                        } else {
                          const apps = await listedApps.json();
                          appEntry = apps.find(app => app.id === 'browser-e2e') || null;
                          appListError = null;
                        }
                      } catch (reason) {
                        appListError = String(reason?.message || reason).slice(0, 500);
                      }
                      appCard = [...document.querySelectorAll('#apps .app-card')]
                        .find(card => card.querySelector('.app-name')?.textContent === 'Browser E2E') || null;
                      embed = [...(appCard?.querySelectorAll('button') || [])]
                        .find(button => button.textContent.trim() === 'Embed') || null;
                      if (appEntry?.name === 'Browser E2E'
                        && appEntry.embed_url === 'https://example.invalid/embed'
                        && appEntry.enabled === true && appCard && embed) break;
                      await delay(100);
                    }
                    const appVisible = Boolean(appEntry?.enabled && appCard);
                    if (!embed) {
                      const visibleApps = [...document.querySelectorAll('#apps .app-card')].map(card => ({
                        name: card.querySelector('.app-name')?.textContent.trim() || null,
                        actions: [...card.querySelectorAll('button')].map(button => button.textContent.trim()),
                      }));
                      throw new Error(`Embedded application action did not render after waiting for the app API and launcher UI: ${JSON.stringify({
                        apiStatus: appListStatus,
                        apiError: appListError,
                        savedApp: appEntry ? {
                          id: appEntry.id,
                          name: appEntry.name,
                          enabled: appEntry.enabled,
                          hasEmbedUrl: Boolean(appEntry.embed_url),
                        } : null,
                        inlineFormError: document.querySelector('#add-app-error')?.textContent.trim() || null,
                        addDialogOpen: document.querySelector('#add-app-dialog')?.open ?? null,
                        visibleApps,
                      })}`);
                    }
                    embed.click();
                    const embedDialog = document.querySelector('#embed-app-dialog');
                    const embeddedFrame = document.querySelector('#embed-app-frame');
                    await waitFor(
                      () => embedDialog.open
                        && embeddedFrame.src === 'https://example.invalid/embed',
                      'embedded application to open',
                    );
                    const embedded = embedDialog.open
                      && embeddedFrame.src === 'https://example.invalid/embed';
                    embedDialog.close();
                    let embedCleared = false;
                    for (let attempt = 0; attempt < 40; attempt += 1) {
                      embedCleared = embeddedFrame.getAttribute('src') === 'about:blank';
                      if (embedCleared) break;
                      await delay(50);
                    }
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
                      && document.querySelector('#plugin-page').textContent.includes('Managed data is retained unless you separately enable its permanent purge below.');
                    const stackRemoved = await request('/api/v1/plugins/apps.core/operations/remove_stack', {
                      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({id: 'browser-e2e-stack'})
                    });
                    const stackAppRemoved = await request('/api/v1/plugins/apps.core/operations/remove', {
                      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({id: 'browser-e2e-catalog'})
                    });
                    const catalogRemoved = await request('/api/v1/plugins/apps.core/operations/remove_catalog', {
                      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({id: 'browser-e2e-catalog'})
                    });
                    return JSON.stringify({themeToggled, customizeOpen: customize.open === false, filesHidden: preferences.nav.files === false, settingsLoaded, adminFlow, ...(!adminFlow ? {adminFlowDiagnostic} : {}), groupCreateResponseRecovery, userCreateResponseRecovery, appVisible, embedded, embedCleared, removed: removed.status, catalogRendered, catalogRemoved: catalogRemoved.status, stackAppSaved: stackAppSaved.status, stackAppRemoved: stackAppRemoved.status, stackRendered, stackManagementRendered, stackRemoved: stackRemoved.status});
                })()""".replace("__OFFICE_FIXTURE_BASE64__", office_docx_fixture_base64()),
            )
        )
        expected = {
            "themeToggled": True,
            "customizeOpen": True,
            "filesHidden": True,
            "settingsLoaded": True,
            "adminFlow": True,
            "groupCreateResponseRecovery": True,
            "userCreateResponseRecovery": True,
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
        external_exposure_ui = json.loads(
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
                    const contributions = await fetch('/api/v1/ui/contributions').then(response => response.json());
                    const page = contributions.find(([plugin, item]) => plugin === 'network.external-exposure'
                      && (item.type === 'page' || item.type === 'workspace_page'));
                    if (!page) throw new Error('External exposure workspace contribution was missing');
                    const tab = [...document.querySelectorAll('#plugin-tools .plugin-tool-tab')]
                      .find(candidate => candidate.textContent.includes('Connectivity'));
                    tab?.click();
                    await waitFor(() => [...document.querySelectorAll('#plugin-tools .plugin-tool-card h3')]
                      .some(candidate => candidate.textContent.trim() === page[1].title), 'external access plan card');
                    const card = [...document.querySelectorAll('#plugin-tools .plugin-tool-card')]
                      .find(candidate => candidate.querySelector('h3')?.textContent.trim() === page[1].title);
                    [...card.querySelectorAll('button')].find(button => button.textContent.trim() === 'Open tool')?.click();
                    try {
                      await waitFor(() => document.querySelector('#plugin-page h2')?.textContent.trim() === 'External access plan'
                        && document.querySelector('#plugin-page .ui-card')
                        && [...document.querySelectorAll('#plugin-page [role="status"]')]
                          .some(item => item.textContent.startsWith('Plan loaded · ')), 'external access plan UI');
                    } catch (error) {
                      const page = document.querySelector('#plugin-page');
                      throw new Error(`${error.message}; visible page state ${JSON.stringify({
                        headings: [...(page?.querySelectorAll('h1,h2,h3') || [])].map(item => item.textContent.trim()),
                        text: page?.innerText.slice(0, 1400),
                        toolTabs: [...document.querySelectorAll('#plugin-tools .plugin-tool-tab')].map(item => item.textContent.trim()),
                        cards: [...document.querySelectorAll('#plugin-tools .plugin-tool-card h3')].map(item => item.textContent.trim()),
                      })}`);
                    }
                    const root = document.querySelector('#plugin-page');
                    const text = root.textContent;
                    const buttons = [...root.querySelectorAll('button')];
                    const apply = buttons.find(button => button.textContent.includes('Apply host firewall'));
                    const rollback = buttons.find(button => button.textContent.includes('Remove managed firewall'));
                    const csrf = sessionStorage.getItem('homekhelper.csrf');
                    const request = (operation) => fetch(`/api/v1/plugins/network.external-exposure/operations/${operation}`, {
                      method: 'POST', credentials: 'same-origin',
                      headers: {'content-type': 'application/json', 'x-csrf-token': csrf}, body: '{}'
                    });
                    const planResponse = await request('plan');
                    const plan = await planResponse.json();
                    const applyResponse = await request('apply_firewall');
                    const applyError = await applyResponse.json();
                    // Capture the production plan state before the fixture plan enables the same
                    // controls. The final assertion must describe the real unconfigured provider.
                    const firewallDisabledBeforeFixture = plan.firewall_provider === 'firewall.unconfigured'
                      && apply?.disabled === true && rollback?.disabled === true
                      && [400, 403].includes(applyResponse.status)
                      && typeof applyError.error === 'string' && applyError.error.length > 0;
                    const firewallDenialBeforeFixture = {
                      provider: plan.firewall_provider,
                      applyDisabled: apply?.disabled,
                      rollbackDisabled: rollback?.disabled,
                      status: applyResponse.status,
                      error: String(applyError.error || '').slice(0, 240),
                    };
                    const realFetch = window.fetch;
                    const mockPlan = {
                      nat_provider: 'router.unconfigured', firewall_provider: 'fixture.firewall',
                      port_forwards: [{exposure_id: 'fixture', protocol: 'tcp', external_port: 443,
                        internal_address: '192.168.1.20', internal_port: 443}],
                      firewall_bindings: [{exposure_id: 'fixture', address: '192.168.1.20', port: 443}],
                      dns_targets: [{hostname: 'fixture.example.test', record_type: 'A', value: '203.0.113.10'}],
                      notes: []
                    };
                    const mockedActions = [];
                    window.fetch = async (input, options) => {
                      const url = String(input);
                      if (url.endsWith('/network.external-exposure/operations/plan')) {
                        return new Response(JSON.stringify(mockPlan), {status: 200, headers: {'content-type': 'application/json'}});
                      }
                      if (url.endsWith('/network.external-exposure/operations/apply_firewall')) {
                        mockedActions.push('apply');
                        return new Response(JSON.stringify({applied: true, provider: 'fixture.firewall'}), {status: 200, headers: {'content-type': 'application/json'}});
                      }
                      if (url.endsWith('/network.external-exposure/operations/rollback_firewall')) {
                        mockedActions.push('rollback');
                        return new Response(JSON.stringify({rolled_back: true, provider: 'fixture.firewall'}), {status: 200, headers: {'content-type': 'application/json'}});
                      }
                      return realFetch.call(window, input, options);
                    };
                    const confirmations = [];
                    const realConfirm = window.confirm;
                    window.confirm = message => { confirmations.push(String(message)); return true; };
                    try {
                      [...root.querySelectorAll('button')].find(button => button.textContent.includes('Refresh plan'))?.click();
                      await waitFor(() => [...root.querySelectorAll('p')].some(node => node.textContent.includes('fixture.firewall')),
                        'fixture firewall plan');
                      const fixtureApply = [...root.querySelectorAll('button')].find(button => button.textContent.includes('Apply host firewall'));
                      const fixtureRollback = [...root.querySelectorAll('button')].find(button => button.textContent.includes('Remove managed firewall'));
                      if (fixtureApply.disabled || fixtureRollback.disabled) throw new Error('fixture firewall controls stayed disabled');
                      fixtureApply.click();
                      await waitFor(() => document.querySelector('#host-access-dialog')?.open, 'firewall administrator elevation prompt');
                      const elevation = document.querySelector('#host-access-form');
                      elevation.elements.password.value = __ADMIN_PASSWORD__;
                      elevation.elements.acknowledged.checked = true;
                      elevation.requestSubmit();
                      await waitFor(() => !document.querySelector('#host-access-dialog')?.open
                        && Boolean(sessionStorage.getItem('homekhelper.host-access-token')), 'firewall elevation token');
                      await waitFor(() => root.textContent.includes('Firewall rules applied through fixture.firewall.'), 'confirmed firewall apply result');
                      await waitFor(() => !fixtureRollback.disabled, 'firewall rollback control enabled after plan refresh');
                      fixtureRollback.click();
                      try {
                        await waitFor(() => root.textContent.includes('Managed firewall rules removed through fixture.firewall.'), 'confirmed firewall rollback result');
                      } catch (error) {
                        throw new Error(`${error.message}; rollback diagnostics ${JSON.stringify({
                          actions: mockedActions,
                          status: [...root.querySelectorAll('[role="status"]')].map(item => item.textContent),
                          dialogOpen: document.querySelector('#host-access-dialog')?.open,
                          tokenPresent: Boolean(sessionStorage.getItem('homekhelper.host-access-token')),
                          rollbackDisabled: fixtureRollback.disabled,
                          confirmations,
                        })}`);
                      }
                    } finally {
                      window.fetch = realFetch;
                      window.confirm = realConfirm;
                    }
                    return JSON.stringify({
                      planOk: planResponse.status === 200 && Array.isArray(plan.port_forwards)
                        && Array.isArray(plan.firewall_bindings) && Array.isArray(plan.dns_targets),
                      firewallDisabled: firewallDisabledBeforeFixture,
                      firewallDenial: firewallDenialBeforeFixture,
                      manualNatDns: text.includes('Router port forwards · configure manually')
                        && text.includes('IPv6 never uses NAT or PCP'),
                      noRawFirewallControls: !root.querySelector('textarea')
                        && [...root.querySelectorAll('input[type="text"]')]
                          .every(input => [
                            'Public IPv4 or IPv6 address',
                            'VPN fallback address for IPv6',
                          ].includes(input.getAttribute('aria-label'))),
                      explicitConfirmation: confirmations.length === 2
                        && confirmations[0].includes('private TCP 443')
                        && confirmations[1].includes('only HomeKhelper-managed'),
                      fixtureApplyAndRollback: mockedActions.join(',') === 'apply,rollback',
                      operationResultsAnnounced: root.querySelectorAll('[aria-live="polite"]').length >= 2,
                    });
                })()""".replace("__ADMIN_PASSWORD__", json.dumps(password)),
            )
        )
        expected_external_exposure_ui = {
            "planOk": True,
            "firewallDisabled": True,
            "manualNatDns": True,
            "noRawFirewallControls": True,
            "explicitConfirmation": True,
            "fixtureApplyAndRollback": True,
            "operationResultsAnnounced": True,
        }
        if any(external_exposure_ui.get(key) is not expected for key, expected in expected_external_exposure_ui.items()):
            raise RuntimeError(f"external exposure plan UI failed: {external_exposure_ui}")
        devtools.command(
            "Page.addScriptToEvaluateOnNewDocument", source=LUKS_UI_FIXTURE_SCRIPT
        )
        evaluate(
            devtools,
            "sessionStorage.setItem('__homekhelperUiTestLuksFixture', '1'); "
            "sessionStorage.removeItem('homekhelper.host-access-token'); "
            "sessionStorage.removeItem('homekhelper.host-access-expiry');",
        )
        navigate_browser(devtools, process, browser_stderr, BASE_URL)
        try:
            luks_recovery_ui = json.loads(
                evaluate(
                    devtools,
                    f"""(async () => {{
                      const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                      const waitFor = async (predicate, description, timeout = 7000) => {{
                        const deadline = Date.now() + timeout;
                        while (Date.now() < deadline) {{
                          if (predicate()) return;
                          await delay(50);
                        }}
                        throw new Error(`${{description}} did not render in time`);
                      }};
                      const activeSession = await fetch('/api/v1/auth/session').then(response => response.json());
                      if (!activeSession.csrf_token || !sessionStorage.getItem('homekhelper.csrf')) throw new Error('LUKS UI test is not running in an authenticated CSRF session');
                      const page = (await fetch('/api/v1/ui/contributions').then(response => response.json()))
                        .find(([plugin, item]) => plugin === 'storage.luks' && item.title === 'LUKS browser fixture');
                      if (!page) throw new Error('test-only LUKS contribution was not injected');
                      const home = [...document.querySelectorAll('#nav button')]
                        .find(button => button.getAttribute('aria-label') === 'Home');
                      home?.click();
                      const storageTab = [...document.querySelectorAll('#plugin-tools .plugin-tool-tab')]
                        .find(tab => tab.textContent.includes('Storage'));
                      storageTab?.click();
                      await waitFor(() => [...document.querySelectorAll('#plugin-tools .plugin-tool-card h3')]
                        .some(heading => heading.textContent.trim() === page[1].title), 'encrypted-volume tool');
                      const card = [...document.querySelectorAll('#plugin-tools .plugin-tool-card')]
                        .find(candidate => candidate.querySelector('h3')?.textContent.trim() === page[1].title);
                      [...card.querySelectorAll('button')].find(button => button.textContent.trim() === 'Open tool')?.click();
                      await waitFor(() => document.querySelector('#plugin-page .luks-recovery-form'), 'recovery-key form');
                      const form = document.querySelector('#plugin-page .luks-recovery-form');
                      const device = form.elements.device;
                      const flowSelect = form.elements.flow;
                      const confirmation = form.elements.confirmation;
                      const calls = window.__homekhelperUiTestLuksCalls;
                      if (form.querySelector('input[type=password]')) throw new Error('raw key material was requested');
                      if (![...device.options].some(option => option.value === 'vdb')) throw new Error('mock device inventory missing');
                      const flowFields = {{
                        enroll_recovery_key: ['current_secret_key','recovery_secret_key'],
                        rotate_recovery_key: ['current_secret_key','old_recovery_secret_key','new_recovery_secret_key'],
                        remove_recovery_key: ['current_secret_key','recovery_secret_key'],
                      }};
                      const confirmations = {{
                        enroll_recovery_key: 'ENROLL LUKS RECOVERY KEY /dev/vdb',
                        rotate_recovery_key: 'ROTATE LUKS RECOVERY KEY /dev/vdb',
                        remove_recovery_key: 'REMOVE LUKS RECOVERY KEY /dev/vdb',
                      }};
                      const setFlow = async id => {{
                        flowSelect.value = id;
                        flowSelect.dispatchEvent(new Event('change', {{bubbles:true}}));
                        device.value = 'vdb';
                        device.dispatchEvent(new Event('change', {{bubbles:true}}));
                        await delay(10);
                        return new Set([...form.querySelectorAll('.luks-recovery-fields input')].map(input => input.name));
                      }};
                      const fill = async (id, refs, exact = confirmations[id]) => {{
                        await setFlow(id);
                        for (const [name, value] of Object.entries(refs)) form.elements[name].value = value;
                        confirmation.value = exact;
                      }};
                      await fill('enroll_recovery_key', {{current_secret_key:'invalid reference', recovery_secret_key:'recovery-ref'}});
                      if (form.checkValidity()) throw new Error('malformed SecretStore reference passed browser validation');
                      await fill('enroll_recovery_key', {{current_secret_key:'current-ref', recovery_secret_key:'recovery-ref'}}, 'wrong confirmation');
                      form.requestSubmit();
                      await waitFor(() => document.querySelector('.luks-recovery-form [role=alert]')?.textContent.includes('confirmation text does not match'), 'confirmation refusal');
                      const before = calls.length;
                      await fill('rotate_recovery_key', {{current_secret_key:'same-ref', old_recovery_secret_key:'same-ref', new_recovery_secret_key:'new-ref'}});
                      form.requestSubmit();
                      await waitFor(() => document.querySelector('.luks-recovery-form [role=alert]')?.textContent.includes('different SecretStore reference'), 'duplicate reference refusal');
                      if (calls.length !== before) throw new Error('invalid references invoked the provider');
                      const originalConfirm = window.confirm;
                      window.confirm = () => true;
                      try {{
                        await fill('enroll_recovery_key', {{current_secret_key:'current-ref', recovery_secret_key:'recovery-ref'}});
                        sessionStorage.removeItem('homekhelper.host-access-token');
                        sessionStorage.removeItem('homekhelper.host-access-expiry');
                        form.requestSubmit();
                        await waitFor(() => document.querySelector('#host-access-dialog')?.open, 'first administrator elevation prompt');
                        document.querySelector('#host-access-dialog [data-action=close-host-access]').click();
                        await waitFor(() => document.querySelector('.luks-recovery-form [role=alert]')?.textContent.includes('cancelled'), 'cancelled elevation feedback');
                        if (calls.length !== before) throw new Error('cancelled elevation invoked the provider');
                        const expectedBodies = {{
                          enroll_recovery_key: {{device:'/dev/vdb',device_identity:'253:16',current_secret_key:'current-ref',recovery_secret_key:'recovery-ref',confirmation:confirmations.enroll_recovery_key}},
                          rotate_recovery_key: {{device:'/dev/vdb',device_identity:'253:16',current_secret_key:'current-ref',old_recovery_secret_key:'old-ref',new_recovery_secret_key:'new-ref',confirmation:confirmations.rotate_recovery_key}},
                          remove_recovery_key: {{device:'/dev/vdb',device_identity:'253:16',current_secret_key:'current-ref',recovery_secret_key:'old-ref',confirmation:confirmations.remove_recovery_key}},
                        }};
                        for (const [index, id] of ['enroll_recovery_key','rotate_recovery_key','remove_recovery_key'].entries()) {{
                          const refs = id === 'enroll_recovery_key'
                            ? {{current_secret_key:'current-ref',recovery_secret_key:'recovery-ref'}}
                            : id === 'rotate_recovery_key'
                              ? {{current_secret_key:'current-ref',old_recovery_secret_key:'old-ref',new_recovery_secret_key:'new-ref'}}
                              : {{current_secret_key:'current-ref',recovery_secret_key:'old-ref'}};
                          await fill(id, refs);
                          const rendered = [...document.querySelectorAll('.luks-recovery-form code')].map(code => code.textContent);
                          if (!rendered.includes(confirmations[id])) throw new Error(`exact confirmation path missing for ${{id}}`);
                          const keys = [...form.querySelectorAll('.luks-recovery-fields input')].map(input => input.name);
                          if (keys.join(',') !== flowFields[id].join(',')) throw new Error(`wrong reference fields for ${{id}}: ${{keys}}`);
                          if (Object.values(refs).some(value => !/^[A-Za-z0-9._-]{{1,128}}$/.test(value))) throw new Error('test reference invalid');
                          sessionStorage.removeItem('homekhelper.host-access-token');
                          sessionStorage.removeItem('homekhelper.host-access-expiry');
                          form.requestSubmit();
                          await waitFor(() => document.querySelector('#host-access-dialog')?.open, `${{id}} elevation prompt`);
                          const elevation = document.querySelector('#host-access-form');
                          elevation.elements.password.value = {json.dumps(password)};
                          elevation.elements.acknowledged.checked = true;
                          elevation.requestSubmit();
                          await waitFor(() => calls.length === before + index + 1, `${{id}} operation request`);
                          const call = calls.at(-1);
                          if (call.operation !== id || !call.elevated || JSON.stringify(call.body) !== JSON.stringify(expectedBodies[id])) {{
                            throw new Error(`wrong elevated payload for ${{id}}: ${{JSON.stringify(call)}}`);
                          }}
                          await waitFor(() => !document.querySelector('#host-access-dialog')?.open, `${{id}} dialog close`);
                          await waitFor(() => document.querySelector('.luks-recovery-form .ui-alert--success')?.textContent.includes('completed'), `${{id}} success feedback`);
                        }}
                        const bootSection = [...document.querySelectorAll('.luks-recovery-manager')]
                          .find(candidate => candidate.querySelector('h3')?.textContent.trim() === 'Boot unlock');
                        if (!bootSection) throw new Error('TPM boot-unlock form was not rendered');
                        const bootForm = bootSection.querySelector('form');
                        const bootDevice = bootForm.querySelector('select');
                        const bootAction = bootForm.querySelectorAll('select')[1];
                        const bootInputs = bootForm.querySelectorAll('.luks-recovery-fields input, .luks-recovery-fields select');
                        const [mountId, secretKey, filesystemUuid, filesystem] = bootInputs;
                        const bootConfirmation = bootForm.querySelector('input[name=confirmation]');
                        const bootFeedback = bootForm.querySelector('[aria-live=polite]');
                        const bootPhrase = enabled => `${{enabled ? 'ENABLE' : 'DISABLE'}} LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media`;
                        const setBootEnable = async () => {{
                          bootDevice.value = 'vdb';
                          bootDevice.dispatchEvent(new Event('change', {{bubbles:true}}));
                          bootAction.value = 'enable_boot_unlock';
                          bootAction.dispatchEvent(new Event('change', {{bubbles:true}}));
                          mountId.value = 'encrypted-media';
                          mountId.dispatchEvent(new Event('input', {{bubbles:true}}));
                          secretKey.value = 'disk-boot-key';
                          filesystemUuid.value = '00000000-0000-4000-8000-000000000001';
                          filesystem.value = 'btrfs';
                          await delay(10);
                        }};
                        const bootCallsBefore = calls.length;
                        await setBootEnable();
                        secretKey.value = 'invalid reference';
                        bootConfirmation.value = bootPhrase(true);
                        if (!secretKey.validity.patternMismatch || bootForm.checkValidity()) {{
                          throw new Error('invalid boot-unlock reference was not blocked by native constraints');
                        }}
                        bootForm.requestSubmit();
                        await delay(50);
                        if (calls.length !== bootCallsBefore) throw new Error('invalid boot-unlock SecretStore reference invoked the provider');
                        await setBootEnable();
                        bootConfirmation.value = 'wrong confirmation';
                        bootForm.requestSubmit();
                        await waitFor(() => bootFeedback.querySelector('[role=alert]')?.textContent.includes('confirmation text does not match'), 'boot-unlock exact confirmation rejection');
                        if (calls.length !== bootCallsBefore) throw new Error('wrong boot-unlock confirmation invoked the provider');
                        bootConfirmation.value = bootPhrase(true);
                        window.confirm = () => false;
                        bootForm.requestSubmit();
                        await delay(50);
                        if (calls.length !== bootCallsBefore) throw new Error('cancelled boot-unlock confirmation invoked the provider');
                        window.confirm = () => true;
                        sessionStorage.removeItem('homekhelper.host-access-token');
                        sessionStorage.removeItem('homekhelper.host-access-expiry');
                        bootForm.requestSubmit();
                        await waitFor(() => document.querySelector('#host-access-dialog')?.open, 'boot-unlock administrator elevation');
                        document.querySelector('#host-access-form').elements.password.value = {json.dumps(password)};
                        document.querySelector('#host-access-form').elements.acknowledged.checked = true;
                        document.querySelector('#host-access-form').requestSubmit();
                        await waitFor(() => calls.length === bootCallsBefore + 1, 'elevated boot-unlock enable request');
                        const enableCall = calls.at(-1);
                        const enableBody = {{device:'/dev/vdb',device_identity:'253:16',mount_id:'encrypted-media',confirmation:bootPhrase(true),secret_key:'disk-boot-key',filesystem_uuid:'00000000-0000-4000-8000-000000000001',filesystem:'btrfs'}};
                        if (enableCall.operation !== 'enable_boot_unlock' || !enableCall.elevated || !enableCall.csrf || JSON.stringify(enableCall.body) !== JSON.stringify(enableBody)) throw new Error(`wrong elevated enable-boot-unlock payload: ${{JSON.stringify(enableCall)}}`);
                        await waitFor(() => bootFeedback.querySelector('.ui-alert--success')?.textContent.includes('Boot unlock enabled'), 'boot-unlock enable success feedback');
                        bootAction.value = 'disable_boot_unlock';
                        bootAction.dispatchEvent(new Event('change', {{bubbles:true}}));
                        await delay(10);
                        bootConfirmation.value = bootPhrase(false);
                        if (!secretKey.closest('label').hidden || secretKey.required) throw new Error('disable boot unlock still requires a SecretStore key');
                        sessionStorage.removeItem('homekhelper.host-access-token');
                        sessionStorage.removeItem('homekhelper.host-access-expiry');
                        bootForm.requestSubmit();
                        await waitFor(() => document.querySelector('#host-access-dialog')?.open, 'boot-unlock disable elevation');
                        document.querySelector('#host-access-form').elements.password.value = {json.dumps(password)};
                        document.querySelector('#host-access-form').elements.acknowledged.checked = true;
                        document.querySelector('#host-access-form').requestSubmit();
                        await waitFor(() => calls.length === bootCallsBefore + 2, 'elevated boot-unlock disable request');
                        const disableCall = calls.at(-1);
                        const disableBody = {{device:'/dev/vdb',device_identity:'253:16',mount_id:'encrypted-media',confirmation:bootPhrase(false)}};
                        if (disableCall.operation !== 'disable_boot_unlock' || !disableCall.elevated || !disableCall.csrf || JSON.stringify(disableCall.body) !== JSON.stringify(disableBody)) throw new Error(`wrong elevated disable-boot-unlock payload: ${{JSON.stringify(disableCall)}}`);
                        await waitFor(() => bootFeedback.querySelector('.ui-alert--success')?.textContent.includes('Boot unlock disabled'), 'boot-unlock disable success feedback');
                      }} finally {{
                        window.confirm = originalConfirm;
                      }}
                      return JSON.stringify({{
                        fixtureContribution: true, inventory: true, secretReferencesOnly: true,
                        authenticatedSessionAndCsrf: Boolean(activeSession.csrf_token),
                        invalidReferenceRejected: true, wrongConfirmationRejected: true,
                        duplicateReferenceRejected: true, cancelledElevationRejected: true,
                        allThreeActionsElevated: calls.slice(before, before + 3).length === 3,
                        operationNames: calls.slice(before).map(call => call.operation),
                        confirmations: calls.slice(before).map(call => call.body.confirmation),
                        bootUnlockEnableDisableElevated: calls.length === before + 5,
                        bootUnlockActions: calls.slice(before + 3).map(call => call.operation),
                        bootUnlockBodies: calls.slice(before + 3).map(call => call.body),
                      }});
                    }})()""",
                    timeout=30,
                )
            )
            expected_luks_recovery_ui = {
                "fixtureContribution": True,
                "inventory": True,
                "secretReferencesOnly": True,
                "authenticatedSessionAndCsrf": True,
                "invalidReferenceRejected": True,
                "wrongConfirmationRejected": True,
                "duplicateReferenceRejected": True,
                "cancelledElevationRejected": True,
                "allThreeActionsElevated": True,
                "operationNames": [
                    "enroll_recovery_key",
                    "rotate_recovery_key",
                    "remove_recovery_key",
                    "enable_boot_unlock",
                    "disable_boot_unlock",
                ],
                "confirmations": [
                    "ENROLL LUKS RECOVERY KEY /dev/vdb",
                    "ROTATE LUKS RECOVERY KEY /dev/vdb",
                    "REMOVE LUKS RECOVERY KEY /dev/vdb",
                    "ENABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media",
                    "DISABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media",
                ],
                "bootUnlockEnableDisableElevated": True,
                "bootUnlockActions": ["enable_boot_unlock", "disable_boot_unlock"],
                "bootUnlockBodies": [
                    {
                        "device": "/dev/vdb",
                        "device_identity": "253:16",
                        "mount_id": "encrypted-media",
                        "confirmation": "ENABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media",
                        "secret_key": "disk-boot-key",
                        "filesystem_uuid": "00000000-0000-4000-8000-000000000001",
                        "filesystem": "btrfs",
                    },
                    {
                        "device": "/dev/vdb",
                        "device_identity": "253:16",
                        "mount_id": "encrypted-media",
                        "confirmation": "DISABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media",
                    },
                ],
            }
            if luks_recovery_ui != expected_luks_recovery_ui:
                raise RuntimeError(f"guided LUKS recovery UI failed: {luks_recovery_ui}")
        finally:
            evaluate(
                devtools,
                "sessionStorage.removeItem('__homekhelperUiTestLuksFixture');",
            )
            navigate_browser(devtools, process, browser_stderr, BASE_URL)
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
                    await waitFor(() => pages.every(([, item]) =>
                      [...document.querySelectorAll('#plugin-tools .plugin-tool-card h3')]
                        .some(heading => heading.textContent.trim() === item.title)),
                      'management workspace cards to finish rendering');
                    const checked = [];
                    for (const [plugin, item] of pages) {
                      const card = [...document.querySelectorAll('#plugin-tools .plugin-tool-card')]
                        .find(candidate => candidate.querySelector('h3')?.textContent.trim() === item.title);
                      const open = card && [...card.querySelectorAll('button')]
                        .find(button => button.textContent.trim() === 'Open tool');
                      if (!open) throw new Error(`${plugin} is not available from the grouped tools: ${JSON.stringify({
                        contribution: item,
                        tabs: [...document.querySelectorAll('#plugin-tools [role=tab]')].map(tab => tab.textContent.trim()),
                        cards: [...document.querySelectorAll('#plugin-tools .plugin-tool-card')].map(candidate => ({
                          title: candidate.querySelector('h3')?.textContent.trim(),
                          buttons: [...candidate.querySelectorAll('button')].map(button => button.textContent.trim()),
                        })),
                      })}`);
                      open.click();
                      const sftpManager = plugin === 'backup.sftp';
                      const workspaceSelector = sftpManager ? '#plugin-page .apps-manager' : '#plugin-page .plugin-workspace';
                      const workspaceTitle = sftpManager ? 'SFTP backup destinations' : item.title;
                      try {
                        await waitFor(
                          () => document.querySelector(`${workspaceSelector} h2`)?.textContent.trim() === workspaceTitle,
                          `${plugin} workspace`,
                        );
                      } catch (error) {
                        const page = document.querySelector('#plugin-page');
                        throw new Error(`${error.message}; workspace state ${JSON.stringify({
                          plugin,
                          contributionTitle: item.title,
                          expectedTitle: workspaceTitle,
                          expectedContainer: workspaceSelector,
                          headings: [...(page?.querySelectorAll('h1,h2,h3') || [])].map(node => node.textContent.trim()),
                          visibleText: page?.innerText.slice(0, 900),
                          renderedContainers: ['.plugin-workspace', '.apps-manager', '.app-manager-editor', '.ui-card', '.ui-empty-state']
                            .map(selector => [selector, page?.querySelectorAll(selector).length || 0]),
                        })}`);
                      }
                      const workspace = document.querySelector(workspaceSelector);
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
        s3_destination_editor = json.loads(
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
                    const csrf = sessionStorage.getItem('homekhelper.csrf');
                    const request = (url, options = {}) => fetch(url, {
                      ...options, credentials: 'same-origin',
                      headers: {'x-csrf-token': csrf, ...(options.headers || {})}
                    });
                    const planId = 'browser-ui-s3-retention-e2e';
                    const api = (operation, body) => request(
                      `/api/v1/plugins/backup.s3/operations/${operation}`,
                      {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(body)}
                    );
                    let created = false;
                    const previousConfirm = window.confirm;
                    const confirmations = [];
                    window.confirm = message => { confirmations.push(String(message)); return true; };
                    try {
                      const contributions = await request('/api/v1/ui/contributions').then(response => response.json());
                      const backupPage = contributions.find(([plugin, item]) => plugin === 'backup.core'
                        && (item.type === 'page' || item.type === 'workspace_page'));
                      if (!backupPage) throw new Error('Backups workspace contribution was missing');
                      const card = [...document.querySelectorAll('#plugin-tools .plugin-tool-card')]
                        .find(candidate => candidate.querySelector('h3')?.textContent.trim() === backupPage[1].title);
                      const open = card && [...card.querySelectorAll('button')]
                        .find(button => button.textContent.trim() === 'Open tool');
                      if (!open) throw new Error('Backups workspace is not available from the grouped tools');
                      open.click();
                      await waitFor(() => document.querySelector('#plugin-page .backup-s3-section'), 'S3 backup controls');
                      const add = [...document.querySelectorAll('#plugin-page .backup-s3-section button')]
                        .find(button => button.textContent.includes('Destination'));
                      if (!add) throw new Error('S3 destination creation action did not render');
                      add.click();
                      const form = document.querySelector('#plugin-page .manager-editor form');
                      if (!form) throw new Error('Guided S3 destination editor did not render');
                      const fields = form.elements;
                      fields.id.value = planId;
                      fields.name.value = 'Browser UI retention destination';
                      fields.endpoint.value = 'https://s3.example.invalid';
                      fields.region.value = 'us-east-1';
                      fields.bucket.value = 'home-backups';
                      fields.prefix.value = 'browser-e2e';
                      fields.access_key_secret_key.value = 'browser-access-reference';
                      fields.secret_key_secret_key.value = 'browser-secret-reference';
                      fields.keep_versions.value = '2';
                      form.requestSubmit();
                      await waitFor(
                        () => [...document.querySelectorAll('#plugin-page .app-manager-card')]
                          .some(candidate => candidate.textContent.includes('Browser UI retention destination')),
                        'saved S3 destination card',
                      );
                      created = true;
                      const destinationCard = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                        .find(candidate => candidate.textContent.includes('Browser UI retention destination'));
                      const edit = [...destinationCard.querySelectorAll('button')]
                        .find(button => button.textContent.trim() === 'Edit');
                      if (!edit) throw new Error('S3 destination edit action did not render');
                      edit.click();
                      await waitFor(() => document.querySelector('#plugin-page .manager-editor form'), 'S3 editor reopening');
                      const reopened = document.querySelector('#plugin-page .manager-editor form');
                      const retention = reopened.elements.keep_versions.value;
                      const accessReference = reopened.elements.access_key_secret_key.value;
                      const secretReference = reopened.elements.secret_key_secret_key.value;
                      const credentialInputs = [...reopened.querySelectorAll('input')]
                        .filter(input => /secret|credential/i.test(input.name));
                      const credentialsAreReferences = credentialInputs.every(input => input.type !== 'password')
                        && accessReference === 'browser-access-reference'
                        && secretReference === 'browser-secret-reference';
                      const cancel = [...reopened.querySelectorAll('button')]
                        .find(button => button.textContent.trim() === 'Cancel');
                      cancel.click();
                      await waitFor(() => [...document.querySelectorAll('#plugin-page .app-manager-card')]
                        .some(candidate => candidate.textContent.includes('Browser UI retention destination')),
                      'S3 destination card after cancel');
                      const savedCard = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                        .find(candidate => candidate.textContent.includes('Browser UI retention destination'));
                      const remove = [...savedCard.querySelectorAll('button')]
                        .find(button => button.textContent.trim() === 'Remove destination');
                      if (!remove) throw new Error('S3 destination removal action did not render');
                      remove.click();
                      await waitFor(() => ![...document.querySelectorAll('#plugin-page .app-manager-card')]
                        .some(candidate => candidate.textContent.includes('Browser UI retention destination')),
                      'removed S3 destination');
                      created = false;
                      const warnedAboutRetention = confirmations.some(message => message.includes('Older remote backup data will be deleted'));
                      const warnedRemoteDataIsKept = confirmations.some(message => message.includes('keeps every remote object'));
                      return JSON.stringify({
                        saved: true,
                        retention: retention === '2',
                        credentialsAreReferences,
                        warnedAboutRetention,
                        warnedRemoteDataIsKept,
                        removed: true,
                      });
                    } finally {
                      window.confirm = previousConfirm;
                      if (created) await api('remove', {id: planId});
                    }
                })()""",
            )
        )
        expected_s3_destination_editor = {
            "saved": True,
            "retention": True,
            "credentialsAreReferences": True,
            "warnedAboutRetention": True,
            "warnedRemoteDataIsKept": True,
            "removed": True,
        }
        if s3_destination_editor != expected_s3_destination_editor:
            raise RuntimeError(f"S3 destination browser flow failed: {s3_destination_editor}")
        backup_fixture = json.loads(
            evaluate(
                devtools,
                """(async () => {
                    const csrf = sessionStorage.getItem('homekhelper.csrf');
                    const request = (url, options = {}) => fetch(url, {
                      ...options, credentials: 'same-origin',
                      headers: {'x-csrf-token': csrf, ...(options.headers || {})}
                    });
                    const operation = async (plugin, name, body) => {
                      const response = await request(
                        `/api/v1/plugins/${plugin}/operations/${name}`,
                        {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(body)}
                      );
                      if (!response.ok) throw new Error(`${plugin}.${name} failed: ${response.status} ${await response.text()}`);
                      return response.json();
                    };
                    const suffix = crypto.randomUUID().slice(0, 8);
                    const jobId = `browser-ui-recovery-${suffix}`;
                    const source = `browser-ui-recovery-source-${suffix}`;
                    const destination = `browser-ui-recovery-data-${suffix}`;
                    const name = `Browser recovery ${suffix}`;
                    let jobSaved = false;
                    try {
                      await operation('files.core', 'mkdir', {path: source});
                      await operation('files.core', 'write_text', {path: `${source}/recovery.txt`, content: 'browser verified backup'});
                      await operation('backup.core', 'upsert', {
                        id: jobId, name, source: `files/${source}`,
                        destination, enabled: true, keep_versions: null,
                      });
                      jobSaved = true;
                      const completed = await operation('backup.core', 'run', {id: jobId});
                      return JSON.stringify({jobId, name, source, destination, version: completed.version});
                    } catch (error) {
                      if (jobSaved) await operation('backup.core', 'remove', {id: jobId});
                      throw error;
                    }
                })()""",
            )
        )
        backup_destination_id = backup_fixture["destination"]
        try:
            stage_local_backup_for_ui(backup_destination_id, backup_fixture["version"])
            local_backup_recovery_ui = json.loads(
                evaluate(
                    devtools,
                    f"""(async () => {{
                        const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                        const waitFor = async (predicate, description, timeout = 5000) => {{
                          const deadline = Date.now() + timeout;
                          while (Date.now() < deadline) {{
                            if (predicate()) return;
                            await delay(50);
                          }}
                          throw new Error(`${{description}} did not render in time`);
                        }};
                        const csrf = sessionStorage.getItem('homekhelper.csrf');
                        const request = (url, options = {{}}) => fetch(url, {{
                          ...options, credentials: 'same-origin',
                          headers: {{'x-csrf-token': csrf, ...(options.headers || {{}})}}
                        }});
                        const operation = async (plugin, name, body) => {{
                          const response = await request(
                            `/api/v1/plugins/${{plugin}}/operations/${{name}}`,
                            {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify(body)}}
                          );
                          if (!response.ok) throw new Error(`${{plugin}}.${{name}} failed: ${{response.status}} ${{await response.text()}}`);
                          return response.json();
                        }};
                        const jobId = {json.dumps(backup_fixture['jobId'])};
                        const version = {json.dumps(backup_fixture['version'])};
                        const previousConfirm = window.confirm;
                        const confirmations = [];
                        window.confirm = message => {{ confirmations.push(String(message)); return true; }};
                        try {{
                          const contributions = await request('/api/v1/ui/contributions').then(response => response.json());
                          const backupPage = contributions.find(([plugin, item]) => plugin === 'backup.core'
                            && (item.type === 'page' || item.type === 'workspace_page'));
                          if (!backupPage) throw new Error('Backups workspace contribution was missing');
                          const tool = [...document.querySelectorAll('#plugin-tools .plugin-tool-card')]
                            .find(candidate => candidate.querySelector('h3')?.textContent.trim() === backupPage[1].title);
                          const open = tool && [...tool.querySelectorAll('button')]
                            .find(button => button.textContent.trim() === 'Open tool');
                          if (!open) throw new Error('Backups workspace is not available from grouped tools');
                          open.click();
                          const jobName = {json.dumps(backup_fixture['name'])};
                          await waitFor(() => [...document.querySelectorAll('#plugin-page .app-manager-card')]
                            .some(card => card.textContent.includes(jobName)), 'local backup job card');
                          const card = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                            .find(candidate => candidate.textContent.includes(jobName));
                          const versions = [...card.querySelectorAll('button')]
                            .find(button => button.textContent.trim() === 'Versions');
                          if (!versions) throw new Error('Local backup Versions action was missing');
                          versions.click();
                          await waitFor(() => [...document.querySelectorAll('#plugin-page .backup-staging-section .backup-version-card')]
                            .some(candidate => candidate.textContent.includes(version)), 'verified interrupted backup');
                          const stagedCard = [...document.querySelectorAll('#plugin-page .backup-staging-section .backup-version-card')]
                            .find(candidate => candidate.textContent.includes(version));
                          if (!stagedCard.textContent.includes('Complete · integrity verified')) {{
                            throw new Error('The UI did not show the interrupted version as verified');
                          }}
                          const publish = [...stagedCard.querySelectorAll('button')]
                            .find(button => button.textContent.trim() === 'Publish version');
                          if (!publish) throw new Error('Verified version publish action was missing');
                          publish.click();
                          await waitFor(() => document.querySelector('#plugin-page .backup-staging-section .empty-app')
                            ?.textContent.includes('No interrupted backup attempts'), 'cleared interrupted backup state');
                          const finalVersions = await operation('backup.core', 'list_versions', {{id: jobId}});
                          const stagedVersions = await operation('backup.core', 'list_staging', {{id: jobId}});
                          const confirmWasShown = confirmations.some(message => message.includes(version)
                            && message.includes('Existing versions will not be replaced'));
                          if (!finalVersions.some(item => item.version === version) || stagedVersions.length !== 0) {{
                            throw new Error('Publishing in the web UI did not preserve the version and clear staging');
                          }}
                          return JSON.stringify({{
                            verifiedBeforePublish: true,
                            publishConfirmed: confirmWasShown,
                            finalVersionListed: true,
                            stagingCleared: true,
                          }});
                        }} finally {{
                          window.confirm = previousConfirm;
                        }}
                    }})()""",
                )
            )
        finally:
            try:
                evaluate(
                    devtools,
                    f"""(async () => {{
                        const csrf = sessionStorage.getItem('homekhelper.csrf');
                        const request = (url, options = {{}}) => fetch(url, {{
                          ...options, credentials: 'same-origin',
                          headers: {{'x-csrf-token': csrf, ...(options.headers || {{}})}}
                        }});
                        const operation = async (plugin, name, body) => request(
                          `/api/v1/plugins/${{plugin}}/operations/${{name}}`,
                          {{method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify(body)}}
                        );
                        const source = {json.dumps(backup_fixture['source'])};
                        const jobId = {json.dumps(backup_fixture['jobId'])};
                        const entries = await operation('files.core', 'list', {{path: source}}).then(response => response.json());
                        for (const entry of entries) await operation('files.core', 'remove', {{path: `${{source}}/${{entry.name}}`}});
                        await operation('files.core', 'remove', {{path: source}});
                        await operation('backup.core', 'remove', {{id: jobId}});
                        return true;
                    }})()""",
                )
            finally:
                remove_local_backup_e2e_destination(backup_destination_id)
        expected_local_backup_recovery_ui = {
            "verifiedBeforePublish": True,
            "publishConfirmed": True,
            "finalVersionListed": True,
            "stagingCleared": True,
        }
        if local_backup_recovery_ui != expected_local_backup_recovery_ui:
            raise RuntimeError(f"Local backup recovery browser flow failed: {local_backup_recovery_ui}")
        file_acl_ui = json.loads(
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
                    const csrf = sessionStorage.getItem('homekhelper.csrf');
                    const request = (url, options = {}) => fetch(url, {
                      ...options, credentials: 'same-origin',
                      headers: {'x-csrf-token': csrf, ...(options.headers || {})}
                    });
                    const archiveFolderVisible = () => [...document.querySelectorAll('#plugin-page .file-row')]
                      .some(row => row.textContent.includes('browser-e2e-archive-folder')
                        && row.querySelector('small')?.textContent === 'Folder');
                    const files = [...document.querySelectorAll('#nav button')]
                      .find(button => button.getAttribute('aria-label') === 'Files');
                    if (!files) throw new Error('Files navigation did not return after the customization check');
                    files.click();
                    await waitFor(
                      () => [...document.querySelectorAll('#plugin-page .file-row')]
                        .some(row => row.textContent.includes('browser-e2e-archive-folder')),
                      'Managed file fixture',
                    );
                    const pdfRow = [...document.querySelectorAll('#plugin-page .file-row')]
                      .find(row => row.textContent.includes('browser-e2e-preview.pdf'));
                    if (!pdfRow) throw new Error('PDF preview fixture did not appear in Files');
                    pdfRow.click();
                    const previewDialog = document.querySelector('#file-editor-dialog');
                    await waitFor(
                      () => previewDialog.open
                        && previewDialog.querySelector('object.file-media-preview__content')?.data?.startsWith('blob:'),
                      'ACL-checked PDF preview object',
                    );
                    const pdfObject = previewDialog.querySelector('object.file-media-preview__content');
                    const pdfPreview = pdfObject.type === 'application/pdf'
                      && pdfObject.querySelector('a[download="browser-e2e-preview.pdf"]') !== null
                      && previewDialog.textContent.includes('Pdf preview');
                    if (!pdfPreview) throw new Error('PDF preview was missing its MIME type, download fallback, or status');
                    [...previewDialog.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Close preview')?.click();
                    await waitFor(() => !previewDialog.open, 'PDF preview close');
                    const csvRow = [...document.querySelectorAll('#plugin-page .file-row')]
                      .find(row => row.textContent.includes('browser-e2e-report.csv'));
                    if (!csvRow) throw new Error('CSV preview fixture did not appear in Files');
                    csvRow.click();
                    await waitFor(
                      () => previewDialog.open && previewDialog.querySelector('.csv-preview-table'),
                      'ACL-checked CSV table preview',
                    );
                    const csvTable = previewDialog.querySelector('.csv-preview-table');
                    const csvPreview = csvTable.caption.textContent.includes('browser-e2e-report.csv')
                      && csvTable.querySelector('th[scope="col"]')?.textContent === 'Name'
                      && [...csvTable.querySelectorAll('tbody td')].some(cell => cell.textContent === 'accessible cell')
                      && previewDialog.querySelector('[aria-live="polite"]')?.textContent.includes('read-only');
                    if (!csvPreview) throw new Error('CSV preview was missing its accessible table or escaped cell text');
                    [...previewDialog.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Close preview')?.click();
                    await waitFor(() => !previewDialog.open, 'CSV preview close');
                    const officeRow = [...document.querySelectorAll('#plugin-page .file-row')]
                      .find(row => row.textContent.includes('browser-e2e-word.docx'));
                    if (!officeRow) throw new Error('Office document fixture did not appear in Files');
                    officeRow.click();
                    try {
                      await waitFor(() => previewDialog.open
                        && previewDialog.textContent.includes('Hello from the Office preview fixture'),
                        'ACL-checked Office document preview');
                    } catch (error) {
                      const response = await request('/api/v1/plugins/office.preview/operations/preview', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({path: 'browser-e2e-word.docx'})
                      });
                      const contributions = await request('/api/v1/ui/contributions').then(value => value.json());
                      throw new Error(`${error.message}; Office preview state ${JSON.stringify({
                        dialogOpen: previewDialog.open,
                        dialogText: previewDialog.innerText.slice(0, 800),
                        officeOpeners: contributions
                          .filter(([plugin, item]) => plugin === 'office.preview' && item.type === 'file_opener')
                          .map(([, item]) => ({title: item.title, operation: item.operation, extensions: item.extensions})),
                        directOperationStatus: response.status,
                        directOperationBody: (await response.text()).slice(0, 800)
                      })}`);
                    }
                    const officeDocumentPreview = previewDialog.textContent.includes('Document preview')
                      && previewDialog.textContent.includes('Hello from the Office preview fixture');
                    [...previewDialog.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Close preview')?.click();
                    await waitFor(() => !previewDialog.open, 'Office document preview close');
                    const archiveSourceRow = [...document.querySelectorAll('#plugin-page .file-row')]
                      .find(candidate => candidate.textContent.includes('browser-e2e-archive-folder'));
                    archiveSourceRow.dispatchEvent(new MouseEvent('contextmenu', {
                      bubbles: true, cancelable: true, clientX: 20, clientY: 20
                    }));
                    const archiveMenu = document.querySelector('#file-context-menu');
                    const createArchive = [...archiveMenu.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Create and download ZIP');
                    if (!createArchive || archiveMenu.hidden) throw new Error('Folder ZIP action did not render');
                    let archiveCreated = false;
                    createArchive.click();
                    await waitFor(
                      () => [...document.querySelectorAll('#plugin-page .file-row')]
                        .some(row => row.textContent.includes('browser-e2e-archive-folder.zip')),
                      'Created ZIP file',
                    );
                    archiveCreated = true;
                    const zipRow = [...document.querySelectorAll('#plugin-page .file-row')]
                      .find(candidate => candidate.textContent.includes('browser-e2e-archive-folder.zip'));
                    zipRow.dispatchEvent(new MouseEvent('contextmenu', {
                      bubbles: true, cancelable: true, clientX: 20, clientY: 20
                    }));
                    const zipMenu = document.querySelector('#file-context-menu');
                    const inspectArchive = [...zipMenu.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Open with Archive inspector');
                    if (!inspectArchive) throw new Error('ZIP archive inspector action did not render');
                    inspectArchive.click();
                    const editor = document.querySelector('#plugin-page #file-editor');
                    if (!editor) throw new Error('Archive inspector did not open in the managed files workspace');
                    await waitFor(
                      () => editor.textContent.includes('archive-note.txt'),
                      'Archive inspector result',
                    );
                    const archiveInspected = editor.textContent.includes('archive-note.txt');
                    [...editor.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Close')?.click();
                    const removedArchiveFile = await request('/api/v1/plugins/files.core/operations/remove', {
                      method: 'POST', headers: {'content-type': 'application/json'},
                      body: JSON.stringify({path: 'browser-e2e-archive-folder/archive-note.txt'})
                    });
                    const removedArchiveFolder = removedArchiveFile.status === 200
                      ? await request('/api/v1/plugins/files.core/operations/remove', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({path: 'browser-e2e-archive-folder'})
                      })
                      : removedArchiveFile;
                    if (removedArchiveFile.status !== 200 || removedArchiveFolder.status !== 200) {
                      throw new Error(`Could not prepare archive extraction destination: ${removedArchiveFile.status}/${removedArchiveFolder.status}`);
                    }
                    const filesNavigation = [...document.querySelectorAll('#nav button')]
                      .find(button => button.getAttribute('aria-label') === 'Files');
                    if (!filesNavigation) throw new Error('Files navigation was unavailable after archive source removal');
                    filesNavigation.click();
                    await waitFor(
                      () => !archiveFolderVisible(),
                      'Archive extraction destination removal',
                    );
                    await waitFor(
                      () => [...document.querySelectorAll('#plugin-page .file-row')]
                        .some(row => row.textContent.includes('browser-e2e-archive-folder.zip')),
                      'Created ZIP after refreshing the file list',
                    );
                    const extractRow = [...document.querySelectorAll('#plugin-page .file-row')]
                      .find(candidate => candidate.textContent.includes('browser-e2e-archive-folder.zip'));
                    extractRow.dispatchEvent(new MouseEvent('contextmenu', {
                      bubbles: true, cancelable: true, clientX: 20, clientY: 20
                    }));
                    const extractMenu = document.querySelector('#file-context-menu');
                    const extractArchive = [...extractMenu.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Extract archive');
                    if (!extractArchive) throw new Error('ZIP extraction action did not render');
                    extractArchive.click();
                    await waitFor(
                      () => archiveFolderVisible(),
                      'Extracted folder',
                    );
                    const extracted = await request('/api/v1/plugins/files.core/operations/read_text', {
                      method: 'POST', headers: {'content-type': 'application/json'},
                      body: JSON.stringify({path: 'browser-e2e-archive-folder/archive-note.txt'})
                    });
                    const extractedContent = extracted.ok ? await extracted.json() : null;
                    if (extracted.status !== 200 || extractedContent?.content !== 'archive browser e2e content') {
                      throw new Error(`Archive extraction did not restore the expected file: ${extracted.status}`);
                    }
                    const row = [...document.querySelectorAll('#plugin-page .file-row')]
                      .find(candidate => candidate.textContent.includes('browser-e2e-acl-note.txt'));
                    row.dispatchEvent(new MouseEvent('contextmenu', {
                      bubbles: true, cancelable: true, clientX: 20, clientY: 20
                    }));
                    const menu = document.querySelector('#file-context-menu');
                    const properties = [...menu.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Properties & permissions');
                    if (!properties || menu.hidden) throw new Error('File context permissions action did not render');
                    properties.click();
                    const dialog = document.querySelector('#file-properties-dialog');
                    await waitFor(() => dialog.open, 'File properties dialog');
                    await waitFor(
                      () => [...document.querySelectorAll('#file-properties-rules button')]
                        .some(button => button.textContent.trim() === 'Add read access'),
                      'File permission editor',
                    );
                    const add = [...document.querySelectorAll('#file-properties-rules button')]
                      .find(button => button.textContent.trim() === 'Add read access');
                    if (!add) throw new Error('File properties did not offer permission management');
                    add.click();
                    const form = document.querySelector('#create-acl-rule-form');
                    form.elements.id.value = 'browser-e2e-file-read-allow';
                    form.elements.priority.value = '100';
                    form.elements.subject_kind.value = 'user';
                    form.elements.subject_value.value = 'browser-e2e-user';
                    form.elements.resource.value = 'file:/browser-e2e-acl-note.txt';
                    form.elements.action.value = 'files.read';
                    form.elements.effect.value = 'allow';
                    form.requestSubmit();
                    let saved = false;
                    for (let attempt = 0; attempt < 40; attempt += 1) {
                      const rules = await request('/api/v1/policy/rules').then(response => response.json());
                      saved = rules.some(rule => rule.id === 'browser-e2e-file-read-allow'
                        && rule.resource === 'file:/browser-e2e-acl-note.txt'
                        && rule.action === 'files.read' && rule.effect === 'allow'
                        && rule.subject?.user === 'browser-e2e-user');
                      if (saved) break;
                      await delay(50);
                    }
                    const folderRow = [...document.querySelectorAll('#plugin-page .file-row')]
                      .find(candidate => candidate.textContent.includes('browser-e2e-acl-folder'));
                    folderRow?.dispatchEvent(new MouseEvent('contextmenu', {
                      bubbles: true, cancelable: true, clientX: 20, clientY: 20
                    }));
                    const folderMenu = document.querySelector('#file-context-menu');
                    const folderProperties = [...folderMenu.querySelectorAll('button')]
                      .find(button => button.textContent.trim() === 'Properties & permissions');
                    if (!folderRow || !folderProperties) throw new Error('Folder permission action did not render');
                    folderProperties.click();
                    await waitFor(() => dialog.open, 'Folder properties dialog');
                    await waitFor(
                      () => [...document.querySelectorAll('#file-properties-rules button')]
                        .some(button => button.textContent.trim() === 'Add read access'),
                      'Folder permission editor',
                    );
                    [...document.querySelectorAll('#file-properties-rules button')]
                      .find(button => button.textContent.trim() === 'Add read access').click();
                    form.elements.id.value = 'browser-e2e-folder-group-read';
                    form.elements.priority.value = '100';
                    form.elements.subject_kind.value = 'group';
                    form.elements.subject_value.value = 'browser-e2e-group';
                    form.elements.resource.value = 'file:/browser-e2e-acl-folder/*';
                    form.elements.action.value = 'files.read';
                    form.elements.effect.value = 'allow';
                    form.requestSubmit();
                    let groupRuleSaved = false;
                    for (let attempt = 0; attempt < 40; attempt += 1) {
                      const rules = await request('/api/v1/policy/rules').then(response => response.json());
                      groupRuleSaved = rules.some(rule => rule.id === 'browser-e2e-folder-group-read'
                        && rule.resource === 'file:/browser-e2e-acl-folder/*'
                        && rule.action === 'files.read' && rule.effect === 'allow'
                        && rule.subject?.group === 'browser-e2e-group');
                      if (groupRuleSaved) break;
                      await delay(50);
                    }
                    const pluginView = await request('/api/v1/policy/rules', {
                      method: 'POST', headers: {'content-type': 'application/json'},
                      body: JSON.stringify({
                        id: 'browser-e2e-files-plugin-view', priority: 100,
                        subject: {user: 'browser-e2e-user'}, resource: 'plugin:files.core',
                        action: 'plugin.view', effect: 'allow'
                      })
                    });
                    const rootList = await request('/api/v1/policy/rules', {
                      method: 'POST', headers: {'content-type': 'application/json'},
                      body: JSON.stringify({
                        id: 'browser-e2e-files-root-list', priority: 100,
                        subject: {user: 'browser-e2e-user'}, resource: 'file:/',
                        action: 'files.read', effect: 'allow'
                      })
                    });
                    const settingsDialog = document.querySelector('#server-settings-dialog');
                    document.querySelector('[data-action="settings"]').click();
                    await waitFor(() => settingsDialog.open, 'Admin settings for ACL verification');
                    document.querySelector('[data-settings-tab="access"]').click();
                    await waitFor(
                      () => [...document.querySelectorAll('#server-acl button')]
                        .some(button => button.textContent.trim() === '+ Create rule'),
                      'ACL rule management controls',
                    );
                    settingsDialog.close();
                    return JSON.stringify({
                      pdfPreview,
                      csvPreview,
                      officeDocumentPreview,
                      archiveCreated,
                      archiveInspected,
                      archiveExtracted: extractedContent?.content === 'archive browser e2e content',
                      propertiesOpened: dialog.open === false,
                      allowRuleSaved: saved,
                      inheritedGroupRuleSaved: groupRuleSaved,
                      filesPluginView: pluginView.status,
                      rootList: rootList.status,
                      aclEditorVisible: [...document.querySelectorAll('#server-acl [aria-label^="Edit access rule "]')]
                        .some(button => button.getAttribute('aria-label') === 'Edit access rule browser-e2e-file-read-allow')
                    });
                })()""",
            )
        )
        if file_acl_ui != {
            "pdfPreview": True,
            "csvPreview": True,
            "officeDocumentPreview": True,
            "archiveCreated": True,
            "archiveInspected": True,
            "archiveExtracted": True,
            "propertiesOpened": True,
            "allowRuleSaved": True,
            "inheritedGroupRuleSaved": True,
            "filesPluginView": 200,
            "rootList": 200,
            "aclEditorVisible": True,
        }:
            raise RuntimeError(f"managed-file ACL UI flow failed: {file_acl_ui}")
        downloaded_archive = archive_download_directory / "browser-e2e-archive-folder.zip"
        for _ in range(100):
            if downloaded_archive.is_file():
                break
            time.sleep(0.1)
        if not downloaded_archive.is_file():
            raise RuntimeError("ZIP file action did not produce a browser download")
        with zipfile.ZipFile(downloaded_archive) as archive:
            if archive.testzip() is not None or archive.read("archive-note.txt") != b"archive browser e2e content":
                raise RuntimeError("downloaded ZIP did not contain the expected managed file")
        # Use a distinct Chromium profile so this is a real ordinary-user browser session, not an
        # administrator API assertion wearing the same cookie.
        restricted_app_and_file_allow = verify_restricted_apps_workspace(
            "browser e2e reset password", expected_file_read=200
        )

        def edit_app_open_effect(effect: str) -> bool:
            result = json.loads(
                evaluate(
                    devtools,
                    f"""(async () => {{
                      const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                      const waitFor = async (predicate, description, timeout = 5000) => {{
                        const deadline = Date.now() + timeout;
                        while (Date.now() < deadline) {{
                          const value = predicate();
                          if (value) return value;
                          await delay(50);
                        }}
                        throw new Error(`Timed out waiting for ${{description}}`);
                      }};
                      const csrf = sessionStorage.getItem('homekhelper.csrf');
                      const request = (url, options = {{}}) => fetch(url, {{
                        ...options, credentials: 'same-origin',
                        headers: {{'x-csrf-token': csrf, ...(options.headers || {{}})}}
                      }});
                      const settings = document.querySelector('#server-settings-dialog');
                      if (!settings.open) document.querySelector('[data-action="settings"]').click();
                      await waitFor(() => settings.open, 'app ACL edit settings dialog');
                      document.querySelector('[data-settings-tab="access"]').click();
                      const edit = await waitFor(() => [...document.querySelectorAll('#server-acl [aria-label]')]
                        .find(button => button.getAttribute('aria-label') === 'Edit access rule browser-e2e-access-open'),
                        'existing app.open ACL edit action');
                      edit.click();
                      const form = document.querySelector('#create-acl-rule-form');
                      await waitFor(() => document.querySelector('#create-acl-rule-dialog').open, 'app ACL edit form');
                      if (form.elements.id.value !== 'browser-e2e-access-open'
                        || form.elements.resource.value !== 'app:browser-e2e-access'
                        || form.elements.action.value !== 'app.open'
                        || form.elements.priority.value !== '100') {{
                        throw new Error('The app.open ACL editor did not preserve resource, action, and equal priority');
                      }}
                      form.elements.effect.value = {json.dumps(effect)};
                      form.requestSubmit();
                      let saved = false;
                      for (let attempt = 0; attempt < 40; attempt += 1) {{
                        const rules = await request('/api/v1/policy/rules').then(response => response.json());
                        saved = rules.some(rule => rule.id === 'browser-e2e-access-open'
                          && rule.resource === 'app:browser-e2e-access' && rule.action === 'app.open'
                          && rule.effect === {json.dumps(effect)} && rule.priority === 100
                          && rule.subject?.group === 'browser-e2e-group');
                        if (saved) break;
                        await delay(50);
                      }}
                      settings.close();
                      return JSON.stringify(saved);
                    }})()""",
                )
            )
            if result is not True:
                raise RuntimeError(f"The app.open ACL editor did not persist effect={effect}: {result}")
            return result

        edit_app_open_effect("deny")
        restricted_app_open_deny = verify_restricted_apps_workspace(
            "browser e2e reset password", expected_file_read=200, expected_app_open=403
        )
        edit_app_open_effect("allow")
        restricted_app_open_allow_restored = verify_restricted_apps_workspace(
            "browser e2e reset password", expected_file_read=200, expected_app_open=200
        )

        def create_equal_priority_app_open_deny() -> bool:
            """Prove an independent deny wins while an equal-priority allow remains active."""
            result = json.loads(
                evaluate(
                    devtools,
                    """(async () => {
                      const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                      const waitFor = async (predicate, description, timeout = 5000) => {
                        const deadline = Date.now() + timeout;
                        while (Date.now() < deadline) {
                          const value = predicate();
                          if (value) return value;
                          await delay(50);
                        }
                        throw new Error(`Timed out waiting for ${description}`);
                      };
                      const csrf = sessionStorage.getItem('homekhelper.csrf');
                      const request = (url, options = {}) => fetch(url, {
                        ...options, credentials: 'same-origin',
                        headers: {'x-csrf-token': csrf, ...(options.headers || {})}
                      });
                      const settings = document.querySelector('#server-settings-dialog');
                      if (!settings.open) document.querySelector('[data-action="settings"]').click();
                      await waitFor(() => settings.open, 'ACL rule creation settings dialog');
                      document.querySelector('[data-settings-tab="access"]').click();
                      const create = await waitFor(() => [...document.querySelectorAll('#server-acl button')]
                        .find(button => button.textContent.trim() === '+ Create rule'),
                        'ACL create rule action');
                      create.click();
                      const dialog = document.querySelector('#create-acl-rule-dialog');
                      await waitFor(() => dialog.open, 'equal-priority deny rule dialog');
                      const form = document.querySelector('#create-acl-rule-form');
                      form.elements.id.value = 'browser-e2e-access-open-deny';
                      form.elements.priority.value = '100';
                      form.elements.subject_kind.value = 'group';
                      form.elements.subject_value.value = 'browser-e2e-group';
                      form.elements.resource.value = 'app:browser-e2e-access';
                      form.elements.action.value = 'app.open';
                      form.elements.effect.value = 'deny';
                      form.requestSubmit();
                      let simultaneousRules = false;
                      for (let attempt = 0; attempt < 40; attempt += 1) {
                        const rules = await request('/api/v1/policy/rules').then(response => response.json());
                        simultaneousRules = rules.some(rule => rule.id === 'browser-e2e-access-open'
                          && rule.priority === 100 && rule.subject?.group === 'browser-e2e-group'
                          && rule.resource === 'app:browser-e2e-access' && rule.action === 'app.open'
                          && rule.effect === 'allow')
                          && rules.some(rule => rule.id === 'browser-e2e-access-open-deny'
                            && rule.priority === 100 && rule.subject?.group === 'browser-e2e-group'
                            && rule.resource === 'app:browser-e2e-access' && rule.action === 'app.open'
                            && rule.effect === 'deny');
                        if (simultaneousRules) break;
                        await delay(50);
                      }
                      settings.close();
                      return JSON.stringify(simultaneousRules);
                    })()""",
                )
            )
            if result is not True:
                raise RuntimeError(
                    "The ACL browser flow did not persist simultaneous equal-priority app.open allow and deny rules"
                )
            return result

        def remove_equal_priority_app_open_deny() -> bool:
            """Remove only the fixture deny through the UI and verify the allow still exists."""
            result = json.loads(
                evaluate(
                    devtools,
                    """(async () => {
                      const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                      const waitFor = async (predicate, description, timeout = 5000) => {
                        const deadline = Date.now() + timeout;
                        while (Date.now() < deadline) {
                          const value = predicate();
                          if (value) return value;
                          await delay(50);
                        }
                        throw new Error(`Timed out waiting for ${description}`);
                      };
                      const csrf = sessionStorage.getItem('homekhelper.csrf');
                      const request = (url, options = {}) => fetch(url, {
                        ...options, credentials: 'same-origin',
                        headers: {'x-csrf-token': csrf, ...(options.headers || {})}
                      });
                      const settings = document.querySelector('#server-settings-dialog');
                      if (!settings.open) document.querySelector('[data-action="settings"]').click();
                      await waitFor(() => settings.open, 'ACL removal settings dialog');
                      document.querySelector('[data-settings-tab="access"]').click();
                      const remove = await waitFor(
                        () => [...document.querySelectorAll('#server-acl [aria-label]')]
                          .find(button => button.getAttribute('aria-label')
                            === 'Remove access rule browser-e2e-access-open-deny'),
                        'equal-priority deny removal action');
                      window.confirm = () => true;
                      remove.click();
                      let allowRemainsAndDenyRemoved = false;
                      for (let attempt = 0; attempt < 40; attempt += 1) {
                        const rules = await request('/api/v1/policy/rules').then(response => response.json());
                        allowRemainsAndDenyRemoved = !rules.some(rule => rule.id === 'browser-e2e-access-open-deny')
                          && rules.some(rule => rule.id === 'browser-e2e-access-open'
                            && rule.priority === 100 && rule.effect === 'allow'
                            && rule.resource === 'app:browser-e2e-access' && rule.action === 'app.open'
                            && rule.subject?.group === 'browser-e2e-group');
                        if (allowRemainsAndDenyRemoved) break;
                        await delay(50);
                      }
                      settings.close();
                      return JSON.stringify(allowRemainsAndDenyRemoved);
                    })()""",
                )
            )
            if result is not True:
                raise RuntimeError(
                    "Removing the competing deny did not preserve the original app.open allow rule"
                )
            return result

        equal_priority_deny_rules_saved = create_equal_priority_app_open_deny()
        restricted_competing_app_open_deny = verify_restricted_apps_workspace(
            "browser e2e reset password", expected_file_read=200, expected_app_open=403
        )
        competing_deny_removed = remove_equal_priority_app_open_deny()
        restricted_competing_app_open_restored = verify_restricted_apps_workspace(
            "browser e2e reset password", expected_file_read=200, expected_app_open=200
        )

        def edit_file_acl_effect(effect: str) -> bool:
            result = json.loads(
                evaluate(
                    devtools,
                    f"""(async () => {{
                      const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
                      const waitFor = async (predicate, description, timeout = 5000) => {{
                        const deadline = Date.now() + timeout;
                        while (Date.now() < deadline) {{
                          const value = predicate();
                          if (value) return value;
                          await delay(50);
                        }}
                        throw new Error(`Timed out waiting for ${{description}}`);
                      }};
                      const csrf = sessionStorage.getItem('homekhelper.csrf');
                      const request = (url, options = {{}}) => fetch(url, {{
                        ...options, credentials: 'same-origin',
                        headers: {{'x-csrf-token': csrf, ...(options.headers || {{}})}}
                      }});
                      const settings = document.querySelector('#server-settings-dialog');
                      if (!settings.open) document.querySelector('[data-action="settings"]').click();
                      await waitFor(() => settings.open, 'ACL edit settings dialog');
                      document.querySelector('[data-settings-tab="access"]').click();
                      const edit = await waitFor(() => [...document.querySelectorAll('#server-acl [aria-label]')]
                        .find(button => button.getAttribute('aria-label') === 'Edit access rule browser-e2e-file-read-allow'),
                        'existing file ACL edit action');
                      edit.click();
                      const form = document.querySelector('#create-acl-rule-form');
                      await waitFor(() => document.querySelector('#create-acl-rule-dialog').open, 'ACL edit form');
                      if (form.elements.id.value !== 'browser-e2e-file-read-allow'
                        || form.elements.resource.value !== 'file:/browser-e2e-acl-note.txt') {{
                        throw new Error('The file ACL edit form was not prefilled with the selected rule');
                      }}
                      form.elements.effect.value = {json.dumps(effect)};
                      form.requestSubmit();
                      let saved = false;
                      for (let attempt = 0; attempt < 40; attempt += 1) {{
                        const rules = await request('/api/v1/policy/rules').then(response => response.json());
                        saved = rules.some(rule => rule.id === 'browser-e2e-file-read-allow'
                          && rule.resource === 'file:/browser-e2e-acl-note.txt'
                          && rule.action === 'files.read' && rule.effect === {json.dumps(effect)}
                          && rule.subject?.user === 'browser-e2e-user');
                        if (saved) break;
                        await delay(50);
                      }}
                      settings.close();
                      return JSON.stringify(saved);
                    }})()""",
                )
            )
            if result is not True:
                raise RuntimeError(f"The ACL editor did not persist effect={effect}: {result}")
            return result

        edit_file_acl_effect("deny")
        restricted_file_deny = verify_restricted_apps_workspace(
            "browser e2e reset password", expected_file_read=403
        )
        edit_file_acl_effect("allow")
        restricted_file_allow_restored = verify_restricted_apps_workspace(
            "browser e2e reset password", expected_file_read=200
        )
        admin_acl_acceptance = {
            "role_and_group_app_grants": interaction["adminFlow"],
            "user_and_group_file_acl_ui": file_acl_ui["allowRuleSaved"]
            and file_acl_ui["inheritedGroupRuleSaved"],
            "user_and_group_app_visible_to_user": restricted_app_and_file_allow["visible"]
            == ["browser-e2e-access", "browser-e2e-user-access"],
            "file_allow_private_deny_and_write_deny": (
                restricted_app_and_file_allow["fileRead"] == 200
                and restricted_app_and_file_allow["privateRead"] == 403
                and restricted_app_and_file_allow["fileWrite"] == 403
            ),
            "app_open_requires_its_own_acl": (
                restricted_app_and_file_allow["appOpenAllowed"] == 200
                and restricted_app_and_file_allow["appOpenDenied"] == 403
            ),
            "equal_priority_app_open_deny_wins_and_allow_restores": (
                restricted_app_open_deny["appOpenAllowed"] == 403
                and restricted_app_open_deny["appOpenDenied"] == 403
                and restricted_app_open_allow_restored["appOpenAllowed"] == 200
            ),
            "independent_equal_priority_deny_wins_and_ui_removal_restores_allow": (
                equal_priority_deny_rules_saved
                and restricted_competing_app_open_deny["appOpenAllowed"] == 403
                and competing_deny_removed
                and restricted_competing_app_open_restored["appOpenAllowed"] == 200
            ),
            "file_explicit_deny_takes_effect": restricted_file_deny["fileRead"] == 403,
            "file_allow_restores_access": restricted_file_allow_restored["fileRead"] == 200,
        }
        if not all(admin_acl_acceptance.values()):
            raise RuntimeError(
                "authenticated admin users/groups/apps/files flow failed: "
                f"{admin_acl_acceptance}"
            )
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
                    const removable = rules.filter(rule =>
                      (rule.subject?.user === 'browser-e2e-user'
                        && (rule.resource === 'plugin:files.core' || rule.resource === 'file:/'
                          || rule.resource === 'file:/browser-e2e-acl-note.txt'
                          || rule.resource === 'file:/browser-e2e-private.txt'
                          || rule.resource === 'plugin:apps.core'
                          || rule.resource === 'app:browser-e2e-user-access'))
                      || rule.id === 'browser-e2e-self-escalation'
                      || (rule.subject?.group === 'browser-e2e-group'
                        && (rule.resource === 'app:browser-e2e-access' || rule.resource === 'plugin:apps.core')))
                      .concat(rules.filter(rule => rule.id === 'browser-e2e-folder-group-read'));
                    const responses = await Promise.all([
                      request('/api/v1/plugins/apps.core/operations/remove', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({id: 'browser-e2e-access'})
                      }),
                      request('/api/v1/plugins/apps.core/operations/remove', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({id: 'browser-e2e-user-access'})
                      }),
                      request('/api/v1/plugins/files.core/operations/remove', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({path: 'browser-e2e-acl-note.txt'})
                      }),
                      request('/api/v1/plugins/files.core/operations/remove', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({path: 'browser-e2e-private.txt'})
                      }),
                      request('/api/v1/plugins/files.core/operations/remove', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({path: 'browser-e2e-preview.pdf'})
                      }),
                      request('/api/v1/plugins/files.core/operations/remove', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({path: 'browser-e2e-report.csv'})
                      }),
                      request('/api/v1/plugins/files.core/operations/remove', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({path: 'browser-e2e-word.docx'})
                      }),
                      request('/api/v1/plugins/files.core/operations/remove', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({path: 'browser-e2e-acl-folder/inherited-note.txt'})
                      }),
                      request('/api/v1/plugins/files.core/operations/remove', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({path: 'browser-e2e-archive-folder/archive-note.txt'})
                      }),
                      request('/api/v1/plugins/files.core/operations/remove', {
                        method: 'POST', headers: {'content-type': 'application/json'},
                        body: JSON.stringify({path: 'browser-e2e-archive-folder.zip'})
                      }),
                      ...removable.map(rule => request(`/api/v1/policy/rules/${encodeURIComponent(rule.id)}`, {method: 'DELETE'})),
                    ]);
                    responses.push(await request('/api/v1/plugins/files.core/operations/remove', {
                      method: 'POST', headers: {'content-type': 'application/json'},
                      body: JSON.stringify({path: 'browser-e2e-archive-folder'})
                    }));
                    responses.push(await request('/api/v1/plugins/files.core/operations/remove', {
                      method: 'POST', headers: {'content-type': 'application/json'},
                      body: JSON.stringify({path: 'browser-e2e-acl-folder'})
                    }));
                    responses.push(await request('/api/v1/users/browser-e2e-user', {method: 'DELETE'}));
                    responses.push(await request('/api/v1/groups/browser-e2e-group', {method: 'DELETE'}));
                    return JSON.stringify(responses.map(response => response.status));
                })()""",
            )
        )
        if any(status not in {200, 204} for status in visibility_cleanup):
            raise RuntimeError(f"restricted Apps workspace fixture cleanup failed: {visibility_cleanup}")
        if CONTAINER_IMAGE:
            devtools.command("Runtime.enable")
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
                        const editedNetwork = `${{network}}-edited`;
                        const initialPublishedPort = 28480;
                        const failedDeploymentPort = 28481;
                        const revisedPublishedPort = 28482;
                        const runtime = {json.dumps(CONTAINER_RUNTIME)};
                        const runtimePlugin = runtime === 'apple_container' ? 'containers.apple' : `containers.${{runtime}}`;
                        const ensureOk = async (response, action) => {{
                          if (response.ok) return response;
                          throw new Error(`${{action}} failed (${{response.status}}): ${{(await response.text()).slice(0, 500)}}`);
                        }};
                        const ensureElevation = async () => {{
                          const response = await ensureOk(await request('/api/v1/auth/host-access-token/challenge', {{
                            method: 'POST', headers: {{'content-type': 'application/json'}},
                            body: JSON.stringify({{password: {json.dumps(password)}}})
                          }}), 'Administrator elevation');
                          const result = await response.json();
                          if (!result.token || result.requires_passkey) throw new Error('Volume fixture cleanup requires password-only administrator elevation');
                          return result.token;
                        }};
                        const retireFixtureVolumes = async (entry, token) => {{
                          let current = entry;
                          for (const volume of current?.package?.deployment?.volumes || []) {{
                            const name = volume?.name;
                            if (typeof name !== 'string' || !name) throw new Error(`Invalid managed volume in stale catalog entry ${{entry.id}}`);
                            const response = await request(`/api/v1/apps/catalog/${{encodeURIComponent(entry.id)}}/volumes/${{encodeURIComponent(name)}}/retire`, {{
                              method: 'POST',
                              headers: {{
                                'content-type': 'application/json',
                                'x-homekhelper-host-access-token': token
                              }},
                              body: JSON.stringify({{
                                request_id: crypto.randomUUID(),
                                expected_entry: current,
                                confirmation: `RETIRE MANAGED VOLUME ${{entry.id}}/${{name}}`
                              }})
                            }});
                            const retirementResult = await (await ensureOk(
                              response,
                              `Retire stale volume ${{entry.id}}/${{name}}`,
                            )).json();
                            current = retirementResult.entry;
                          }}
                          return current;
                        }};
                        const previousConfirm = window.confirm;
                        const confirmations = [];
                        window.confirm = message => {{ confirmations.push(String(message)); return true; }};
                        console.log('HK_UI_E2E: container flow started', runtime);
                        // Clean fixtures left by an interrupted prior browser run before creating
                        // them again. These are unique test IDs inside the disposable guest.
                        await ensureOk(await request('/api/v1/plugins/apps.core/operations/remove_stack', {{
                          method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id: 'browser-ui-container-stack-e2e'}})
                        }}), 'Remove stale stack metadata');
                        let runtimeInventory = await ensureOk(await request(`/api/v1/plugins/${{runtimePlugin}}/operations/list`, {{
                          method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                        }}), 'Inspect stale runtime workloads');
                        let runtimeOutput = String((await runtimeInventory.json()).output || '');
                        for (const id of [appId]) {{
                          const found = runtimeOutput.split('\\n').filter(Boolean).some(line => {{
                            try {{ const row = JSON.parse(line); return String(row.Names || row.names || row.Name || row.name || '').includes(id); }} catch {{ return false; }}
                          }});
                          if (!found) continue;
                          await ensureOk(await request(`/api/v1/plugins/${{runtimePlugin}}/operations/stop`, {{
                            method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id}})
                          }}), `Stop stale workload ${{id}}`);
                          await ensureOk(await request(`/api/v1/plugins/${{runtimePlugin}}/operations/remove`, {{
                            method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id}})
                          }}), `Remove stale workload ${{id}}`);
                        }}
                        await ensureOk(await request('/api/v1/plugins/apps.core/operations/remove', {{
                          method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id: appId}})
                        }}), `Remove stale launcher ${{appId}}`);
                        const existingCatalogResponse = await ensureOk(await request('/api/v1/plugins/apps.core/operations/list_catalog', {{
                          method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                        }}), 'Inspect stale app catalog');
                        const existingCatalog = await existingCatalogResponse.json();
                        const staleEntries = [appId]
                          .map(id => existingCatalog.find(entry => entry.id === id)).filter(Boolean);
                        const elevationToken = staleEntries.some(entry => entry.package?.deployment?.volumes?.length)
                          ? await ensureElevation() : null;
                        for (const entry of staleEntries) {{
                          const updatedEntry = await retireFixtureVolumes(entry, elevationToken);
                          if (updatedEntry) await ensureOk(await request('/api/v1/plugins/apps.core/operations/remove_catalog', {{
                            method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id: entry.id}})
                          }}), `Remove stale catalog entry ${{entry.id}}`);
                        }}
                        const networkInventory = await ensureOk(await request(`/api/v1/plugins/${{runtimePlugin}}/operations/list_networks`, {{
                          method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                        }}), 'Inspect stale runtime networks');
                        const networkOutput = String((await networkInventory.json()).output || '');
                        for (const id of [network, editedNetwork]) {{
                          const found = networkOutput.split('\\n').filter(Boolean).some(line => {{
                            try {{ const row = JSON.parse(line); return (row.Name || row.name) === id; }} catch {{ return false; }}
                          }});
                          if (found) await ensureOk(await request(`/api/v1/plugins/${{runtimePlugin}}/operations/remove_network`, {{
                            method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id}})
                          }}), `Remove stale network ${{id}}`);
                        }}
                        console.log('HK_UI_E2E: stale runtime fixtures removed');
                        const catalog = {{
                          manifest_version: 1, id: appId, name: 'Browser UI container E2E', runtime,
                          description: 'Disposable Docker UI test workload',
                          package: {{
                            format_version: 1, image: {json.dumps(CONTAINER_IMAGE)},
                            deployment: {{ports: runtime === 'apple_container' ? [] : [{{host_port: initialPublishedPort, container_port: 80, protocol: 'tcp'}}], volumes: [], networks: runtime === 'apple_container' ? [{{name: network, exposure: 'internal'}}] : [], secret_environment: [], requested_capabilities: [], privileged_access: [], launcher: null}}
                          }}
                        }};
                        const saved = await request('/api/v1/plugins/apps.core/operations/upsert_catalog', {{
                          method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify(catalog)
                        }});
                        if (saved.status !== 200) throw new Error(`Could not save Docker UI catalog fixture (${{saved.status}}): ${{(await saved.text()).slice(0, 500)}}`);
                        console.log('HK_UI_E2E: catalog fixture saved');
                        const appsNavigation = [...document.querySelectorAll('#nav button')]
                          .find(button => button.getAttribute('aria-label') === 'Apps');
                        appsNavigation.click();
                        let deploy = null;
                        for (let attempt = 0; attempt < 120; attempt += 1) {{
                          const card = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                            .find(candidate => candidate.textContent.includes('Browser UI container E2E'));
                          deploy = [...(card?.querySelectorAll('button') || [])]
                            .find(button => button.textContent.trim() === 'Deploy');
                          if (deploy) break;
                          await delay(100);
                        }}
                        if (!deploy || deploy.textContent.trim() !== 'Deploy') {{
                          const cards = [...document.querySelectorAll('#plugin-page .app-manager-card')];
                          const pageState = {{
                            title: document.querySelector('#page-title')?.textContent.trim() || null,
                            pluginPageHidden: document.querySelector('#plugin-page')?.hidden ?? null,
                            appsManagerRendered: Boolean(document.querySelector('#plugin-page .apps-manager')),
                            targetCardPresent: cards.some(card => card.textContent.includes('Browser UI container E2E')),
                            cardTitles: cards.map(card => card.textContent.trim().slice(0, 180)).slice(0, 12),
                            buttons: [...document.querySelectorAll('#plugin-page button')]
                              .map(button => button.textContent.trim()).filter(Boolean).slice(0, 30),
                          }};
                          throw new Error(`Docker catalog Deploy action did not render; page state: ${{JSON.stringify(pageState)}}`);
                        }}
                        deploy.click();
                        await delay(100);
                        const deployForm = document.querySelector('#plugin-page form.manager-form');
                        deployForm.elements.url.value = 'https://container.example.test/';
                        deployForm.requestSubmit();
                        console.log('HK_UI_E2E: first deployment submitted');
                        let deploymentConfirmationShown = false;
                        for (let attempt = 0; attempt < 300; attempt += 1) {{
                          deploymentConfirmationShown = confirmations.some(message =>
                            message.includes('Deploy Browser UI container E2E from'));
                          if (deploymentConfirmationShown) break;
                          await delay(50);
                        }}
                        if (!deploymentConfirmationShown) throw new Error('Deployment did not show its confirmation prompt');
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
                          const feedback = document.querySelector('#plugin-page .manager-form .ui-alert:not([hidden])');
                          throw new Error(`Deployment did not return to the Apps manager: ${{feedback?.textContent || 'no UI error'}}`);
                        }}
                        console.log('HK_UI_E2E: first deployment visible');
                        let imageUpdated = false;
                        let deploymentEditApplied = false;
                        let revisedVolume = null;
                        let rejectedBeforeMutation = false;
                        let rollbackVerified = false;
                        const nextImage = {json.dumps(CONTAINER_UPDATE_IMAGE)};
                        const rollbackImage = {json.dumps(CONTAINER_ROLLBACK_IMAGE)};
                        const previewConfirmAndSubmit = async (form, image) => {{
                          form.elements.image.value = image;
                          form.elements.image.dispatchEvent(new Event('input', {{bubbles: true}}));
                          const previewButton = [...form.querySelectorAll('button')]
                            .find(button => button.textContent.trim() === 'Preview update');
                          if (!previewButton) throw new Error('Image update preview action did not render');
                          previewButton.click();
                          const preview = form.querySelector('.manager-update-preview');
                          for (let attempt = 0; attempt < 100; attempt += 1) {{
                            if (preview && !preview.hidden && !previewButton.disabled) break;
                            await delay(250);
                          }}
                          if (!preview || preview.hidden) throw new Error('Image update preview did not complete');
                          const reviewed = preview.querySelector('input[type="checkbox"]');
                          const confirmation = form.elements.namedItem('update-confirmation');
                          const submit = form.querySelector('button[type="submit"]');
                          if (!reviewed || !confirmation || !submit) throw new Error('Image update confirmation controls did not render');
                          reviewed.checked = true;
                          reviewed.dispatchEvent(new Event('change', {{bubbles: true}}));
                          confirmation.value = `UPDATE APP ${{appId}}`;
                          confirmation.dispatchEvent(new Event('input', {{bubbles: true}}));
                          if (submit.disabled) throw new Error('Exact image update confirmation was not accepted');
                          form.requestSubmit();
                        }};
                        if (nextImage) {{
                          const appCards = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                            .filter(card => card.textContent.includes('Browser UI container E2E'));
                          const inventoryBeforeUpdate = await request(`/api/v1/plugins/${{runtimePlugin}}/operations/list`, {{
                            method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                          }});
                          if (!inventoryBeforeUpdate.ok) throw new Error('Could not inspect the deployed workload before image update');
                          const beforeOutput = String((await inventoryBeforeUpdate.json()).output || '');
                          const beforeRows = beforeOutput.split('\\n').filter(Boolean).map(line => {{
                            try {{ return JSON.parse(line); }} catch {{ return null; }}
                          }}).filter(Boolean);
                          const beforeWorkload = beforeRows.find(record =>
                            String(record.Names || record.names || record.Name || record.name || '').includes(appId));
                          if (!beforeWorkload) throw new Error('Deployed workload was not present before image update');
                          const originalRuntimeImage = String(beforeWorkload.Image || beforeWorkload.image || '');
                          const originalWorkloadId = String(beforeWorkload.ID || beforeWorkload.Id || beforeWorkload.id || '');
                          const wasRunning = /^(?:up(?:\\s|$)|running(?:\\s|$))/i
                            .test(String(beforeWorkload.State || beforeWorkload.state || '').trim());
                          const updateButton = appCards.flatMap(card => [...card.querySelectorAll('button')])
                            .find(button => button.textContent.trim() === 'Update image');
                          if (!updateButton || updateButton.disabled) throw new Error(`Image update action did not render: ${{updateButton?.title || appCards.map(card => card.textContent).join(' | ') || 'catalog card missing'}}`);
                          window.confirm = () => true;
                          updateButton.click();
                          await delay(100);
                          const updateForm = document.querySelector('#plugin-page form.manager-form');
                          if (!updateForm?.elements.image) throw new Error('Image update form did not render');
                          const rejectedImage = {json.dumps(CONTAINER_FAILURE_IMAGE)};
                          updateForm.elements.image.value = rejectedImage;
                          updateForm.requestSubmit();
                        console.log('HK_UI_E2E: rejected image update submitted');
                          for (let attempt = 0; attempt < 40; attempt += 1) {{
                            await delay(250);
                            const feedback = document.querySelector('#plugin-page form.manager-form .ui-alert--danger:not([hidden])');
                            if (!feedback) continue;
                            const [catalogState, runtimeState] = await Promise.all([
                              request('/api/v1/plugins/apps.core/operations/list_catalog', {{
                                method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                              }}),
                              request(`/api/v1/plugins/${{runtimePlugin}}/operations/list`, {{
                                method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                              }}),
                            ]);
                            const entries = catalogState.ok ? await catalogState.json() : [];
                            const output = runtimeState.ok ? String((await runtimeState.json()).output || '') : '';
                            const rows = output.split('\\n').filter(Boolean).map(line => {{
                              try {{ return JSON.parse(line); }} catch {{ return null; }}
                            }}).filter(Boolean);
                            const unchanged = rows.find(record =>
                              String(record.Names || record.names || record.Name || record.name || '').includes(appId));
                            const unchangedImage = String(unchanged?.Image || unchanged?.image || '');
                            const unchangedRunning = /^(?:up(?:\\s|$)|running(?:\\s|$))/i
                              .test(String(unchanged?.State || unchanged?.state || '').trim());
                            rejectedBeforeMutation = entries.find(entry => entry.id === appId)?.package?.image
                              === {json.dumps(CONTAINER_IMAGE)}
                              && unchangedImage === originalRuntimeImage
                              && unchangedRunning === wasRunning;
                            if (rejectedBeforeMutation) break;
                          }}
                          if (!rejectedBeforeMutation) throw new Error('Invalid image update changed catalog or workload state');
                          await previewConfirmAndSubmit(updateForm, nextImage);
                          console.log('HK_UI_E2E: valid image update submitted');
                          let imageUpdateObservation = null;
                          for (let attempt = 0; attempt < 100; attempt += 1) {{
                            await delay(250);
                            const updateError = document.querySelector('#plugin-page form.manager-form .ui-alert--danger:not([hidden])');
                            if (updateError) throw new Error(`Image update reported failure: ${{updateError.textContent}}`);
                            const catalogState = await request('/api/v1/plugins/apps.core/operations/list_catalog', {{
                              method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                            }});
                            const entries = catalogState.ok ? await catalogState.json() : [];
                            const updated = entries.find(entry => entry.id === appId)?.package?.image === nextImage;
                            if (!updated) continue;
                            const inventory = await request(`/api/v1/plugins/${{runtimePlugin}}/operations/list`, {{
                              method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                            }});
                            const output = inventory.ok ? String((await inventory.json()).output || '') : '';
                            const rows = output.split('\\n').filter(Boolean).map(line => {{
                              try {{ return JSON.parse(line); }} catch {{ return null; }}
                            }}).filter(Boolean);
                            const workload = rows.find(record =>
                              String(record.Names || record.names || record.Name || record.name || '').includes(appId));
                            const currentImage = String(workload?.Image || workload?.image || '');
                            const currentWorkloadId = String(workload?.ID || workload?.Id || workload?.id || '');
                            const stillRunning = /^(?:up(?:\\s|$)|running(?:\\s|$))/i
                              .test(String(workload?.State || workload?.state || '').trim());
                            const sameRunningState = workload && stillRunning === wasRunning;
                            const replacedContainer = Boolean(currentWorkloadId && originalWorkloadId
                              && currentWorkloadId !== originalWorkloadId);
                            imageUpdateObservation = {{currentImage, runtimeState: workload?.State || workload?.state, currentWorkloadId, originalWorkloadId, replacedContainer, stillRunning, sameRunningState}};
                            imageUpdated = Boolean(workload && replacedContainer && sameRunningState);
                            if (imageUpdated) break;
                          }}
                          window.confirm = () => false;
                          if (!imageUpdated) throw new Error(`The new image or prior lifecycle state was not observed: ${{JSON.stringify({{nextImage, wasRunning, imageUpdateObservation}})}}`);
                          console.log('HK_UI_E2E: image replacement observed');

                          let editDefinition = null;
                          for (let attempt = 0; attempt < 40; attempt += 1) {{
                            const appCards = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                              .filter(card => card.textContent.includes('Browser UI container E2E'));
                            editDefinition = appCards.flatMap(card => [...card.querySelectorAll('button')])
                              .find(button => button.textContent.trim() === 'Edit definition');
                            if (editDefinition && !editDefinition.disabled) break;
                            await delay(250);
                          }}
                          if (!editDefinition || editDefinition.disabled) throw new Error('Catalog definition editor did not render');
                          const beforeDefinitionEditResponse = await request(`/api/v1/plugins/${{runtimePlugin}}/operations/list`, {{
                            method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                          }});
                          const beforeDefinitionEditOutput = beforeDefinitionEditResponse.ok
                            ? String((await beforeDefinitionEditResponse.json()).output || '') : '';
                          const beforeDefinitionEditRows = beforeDefinitionEditOutput.split('\\n').filter(Boolean).map(line => {{
                            try {{ return JSON.parse(line); }} catch {{ return null; }}
                          }}).filter(Boolean);
                          const beforeDefinitionEditWorkload = beforeDefinitionEditRows.find(record =>
                            String(record.Names || record.names || record.Name || record.name || '').includes(appId));
                          const beforeDefinitionEditId = String(beforeDefinitionEditWorkload?.ID || beforeDefinitionEditWorkload?.Id || beforeDefinitionEditWorkload?.id || '');
                          window.confirm = () => true;
                          editDefinition.click();
                          await delay(100);
                          const definitionForm = document.querySelector('#plugin-page form.manager-form');
                          if (!definitionForm?.elements.deployment || !definitionForm.elements.image) {{
                            throw new Error('Catalog deployment editor fields did not render');
                          }}
                          const portRow = definitionForm.querySelector('[data-deployment-list="ports"] .deployment-row');
                          const hostPortField = portRow?.querySelector('[data-deployment-field="host_port"]');
                          const deploymentEditorReady = Boolean(portRow && hostPortField
                            && definitionForm.querySelector('[data-deployment-list="volumes"]')
                            && definitionForm.querySelector('[data-deployment-list="networks"]')
                            && definitionForm.querySelector('.deployment-advanced'));
                          if (!deploymentEditorReady) throw new Error('Guided deployment fields did not render');
                          hostPortField.value = String(revisedPublishedPort);
                          hostPortField.dispatchEvent(new Event('input', {{bubbles: true}}));
                          const networkList = definitionForm.querySelector('[data-deployment-list="networks"]');
                          networkList.parentElement.querySelector('.deployment-add').click();
                          const networkRow = networkList.querySelector('.deployment-row');
                          const networkNameField = networkRow?.querySelector('[data-deployment-field="name"]');
                          if (!networkNameField) throw new Error('Guided network controls did not render');
                          networkNameField.value = editedNetwork;
                          networkNameField.dispatchEvent(new Event('input', {{bubbles: true}}));
                          if (runtime !== 'apple_container') {{
                            const volumeList = definitionForm.querySelector('[data-deployment-list="volumes"]');
                            volumeList.parentElement.querySelector('.deployment-add').click();
                            const volumeRow = volumeList.querySelector('.deployment-row');
                            const volumeNameField = volumeRow?.querySelector('[data-deployment-field="name"]');
                            const volumePathField = volumeRow?.querySelector('[data-deployment-field="mount_path"]');
                            if (!volumeNameField || !volumePathField) throw new Error('Guided managed-volume controls did not render');
                            volumeNameField.value = 'browser-ui-data-e2e';
                            volumeNameField.dispatchEvent(new Event('input', {{bubbles: true}}));
                            volumePathField.value = '/e2e';
                            volumePathField.dispatchEvent(new Event('input', {{bubbles: true}}));
                            revisedVolume = {{name: 'browser-ui-data-e2e', mount_path: '/e2e', read_only: false}};
                          }}
                          const revisedDeployment = JSON.parse(definitionForm.elements.deployment.value);
                          if (revisedDeployment.ports[0].host_port !== revisedPublishedPort
                            || revisedDeployment.networks[0]?.name !== editedNetwork
                            || (revisedVolume && JSON.stringify(revisedDeployment.volumes[0]) !== JSON.stringify(revisedVolume))) {{
                            throw new Error('Guided deployment controls did not update the deployment definition');
                          }}
                          definitionForm.requestSubmit();
                          console.log('HK_UI_E2E: guided definition update submitted');
                          let definitionEditObservation = null;
                          for (let attempt = 0; attempt < 100; attempt += 1) {{
                            await delay(250);
                            const failure = document.querySelector('#plugin-page form.manager-form .ui-alert--danger:not([hidden])');
                            if (failure) throw new Error(`Deployment definition update failed: ${{failure.textContent}}`);
                            const [catalogState, runtimeState] = await Promise.all([
                              request('/api/v1/plugins/apps.core/operations/list_catalog', {{
                                method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                              }}),
                              request(`/api/v1/plugins/${{runtimePlugin}}/operations/list`, {{
                                method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                              }}),
                            ]);
                            const entries = catalogState.ok ? await catalogState.json() : [];
                            const output = runtimeState.ok ? String((await runtimeState.json()).output || '') : '';
                            const rows = output.split('\\n').filter(Boolean).map(line => {{
                              try {{ return JSON.parse(line); }} catch {{ return null; }}
                            }}).filter(Boolean);
                            const workload = rows.find(record =>
                              String(record.Names || record.names || record.Name || record.name || '').includes(appId));
                            const entry = entries.find(candidate => candidate.id === appId);
                            const workloadId = String(workload?.ID || workload?.Id || workload?.id || '');
                            const runtimePorts = JSON.stringify(workload?.Ports ?? workload?.ports ?? '');
                            const runtimeNetworks = JSON.stringify(workload?.Networks ?? workload?.networks ?? '');
                            const runtimeMounts = JSON.stringify(workload?.Mounts ?? workload?.mounts ?? '');
                            const running = /^(?:up(?:\\s|$)|running(?:\\s|$))/i
                              .test(String(workload?.State || workload?.state || '').trim());
                            definitionEditObservation = {{
                              catalogPort: entry?.package?.deployment?.ports?.[0]?.host_port,
                              catalogNetwork: entry?.package?.deployment?.networks?.[0]?.name,
                              runtimePorts,
                              runtimeNetworks,
                              runtimeMounts,
                              beforeDefinitionEditId,
                              workloadId,
                              running,
                            }};
                            deploymentEditApplied = entry?.package?.deployment?.ports?.[0]?.host_port === revisedPublishedPort
                              && entry?.package?.deployment?.networks?.[0]?.name === editedNetwork
                              && (!revisedVolume || (entry?.package?.deployment?.volumes?.[0]?.name === revisedVolume.name
                                && entry?.package?.deployment?.volumes?.[0]?.mount_path === revisedVolume.mount_path
                                && runtimeMounts.length > 2))
                              && runtimePorts.includes(String(revisedPublishedPort))
                              && runtimeNetworks.includes(editedNetwork)
                              && Boolean(workloadId && workloadId !== beforeDefinitionEditId)
                              && running;
                            if (deploymentEditApplied) break;
                          }}
                          window.confirm = () => false;
                          if (!deploymentEditApplied) {{
                            throw new Error(`Deployment edit was not materialized by the runtime: ${{JSON.stringify(definitionEditObservation)}}`);
                          }}
                          console.log('HK_UI_E2E: guided definition update observed');
                        }}
                        if (nextImage && rollbackImage) {{
                          const beforeRollbackResponse = await request(`/api/v1/plugins/${{runtimePlugin}}/operations/list`, {{
                            method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                          }});
                          const beforeRollbackOutput = beforeRollbackResponse.ok
                            ? String((await beforeRollbackResponse.json()).output || '') : '';
                          const beforeRollbackRows = beforeRollbackOutput.split('\\n').filter(Boolean).map(line => {{
                            try {{ return JSON.parse(line); }} catch {{ return null; }}
                          }}).filter(Boolean);
                          const beforeRollbackWorkload = beforeRollbackRows.find(record =>
                            String(record.Names || record.names || record.Name || record.name || '').includes(appId));
                          const beforeRollbackId = String(beforeRollbackWorkload?.ID || beforeRollbackWorkload?.Id || beforeRollbackWorkload?.id || '');
                          const beforeRollbackRunning = /^(?:up(?:\\s|$)|running(?:\\s|$))/i
                            .test(String(beforeRollbackWorkload?.State || beforeRollbackWorkload?.state || '').trim());
                          let rollbackButton = null;
                          for (let attempt = 0; attempt < 100; attempt += 1) {{
                            rollbackButton = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                              .filter(card => card.textContent.includes('Browser UI container E2E'))
                              .flatMap(card => [...card.querySelectorAll('button')])
                              .find(button => button.textContent.trim() === 'Update image');
                            if (rollbackButton && !rollbackButton.disabled) break;
                            await delay(50);
                          }}
                          if (!beforeRollbackId || !rollbackButton || rollbackButton.disabled) {{
                            throw new Error(`Could not prepare live replacement-failure rollback: ${{JSON.stringify({{
                              beforeRollbackId,
                              beforeRollbackRunning,
                              rollbackButtonFound: Boolean(rollbackButton),
                              rollbackButtonDisabled: rollbackButton?.disabled ?? null,
                              pluginPageText: document.querySelector('#plugin-page')?.innerText.slice(0, 1200) ?? null,
                              matchingCards: [...document.querySelectorAll('#plugin-page .app-manager-card')]
                                .filter(card => card.textContent.includes('Browser UI container E2E'))
                                .map(card => ({{text: card.innerText.slice(0, 500), buttons: [...card.querySelectorAll('button')]
                                  .map(button => ({{text: button.textContent.trim(), disabled: button.disabled}}))}})),
                              runtimeRows: beforeRollbackRows,
                            }})}}`);
                          }}
                          window.confirm = () => true;
                          rollbackButton.click();
                          await delay(100);
                          const rollbackForm = document.querySelector('#plugin-page form.manager-form');
                          if (!rollbackForm?.elements.image) throw new Error('Rollback image update form did not render');
                          await previewConfirmAndSubmit(rollbackForm, rollbackImage);
                          let rollbackObservation = null;
                          for (let attempt = 0; attempt < 100; attempt += 1) {{
                            await delay(250);
                            const failure = document.querySelector('#plugin-page form.manager-form .ui-alert--danger:not([hidden])');
                            if (!failure) continue;
                            const [catalogState, runtimeState] = await Promise.all([
                              request('/api/v1/plugins/apps.core/operations/list_catalog', {{
                                method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                              }}),
                              request(`/api/v1/plugins/${{runtimePlugin}}/operations/list`, {{
                                method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                              }}),
                            ]);
                            const entries = catalogState.ok ? await catalogState.json() : [];
                            const output = runtimeState.ok ? String((await runtimeState.json()).output || '') : '';
                            const rows = output.split('\\n').filter(Boolean).map(line => {{
                              try {{ return JSON.parse(line); }} catch {{ return null; }}
                            }}).filter(Boolean);
                            const restored = rows.find(record =>
                              String(record.Names || record.names || record.Name || record.name || '').includes(appId));
                            const restoredId = String(restored?.ID || restored?.Id || restored?.id || '');
                            const restoredPorts = JSON.stringify(restored?.Ports ?? restored?.ports ?? '');
                            const restoredNetworks = JSON.stringify(restored?.Networks ?? restored?.networks ?? '');
                            const restoredMounts = JSON.stringify(restored?.Mounts ?? restored?.mounts ?? '');
                            const restoredDeployment = entries.find(entry => entry.id === appId)?.package?.deployment;
                            const restoredRunning = /^(?:up(?:\\s|$)|running(?:\\s|$))/i
                              .test(String(restored?.State || restored?.state || '').trim());
                            rollbackObservation = {{
                              catalogImage: entries.find(entry => entry.id === appId)?.package?.image,
                              catalogPort: entries.find(entry => entry.id === appId)?.package?.deployment?.ports?.[0]?.host_port,
                              catalogVolume: restoredDeployment?.volumes?.[0],
                              runtimeMounts: restoredMounts,
                              catalogNetwork: entries.find(entry => entry.id === appId)?.package?.deployment?.networks?.[0]?.name,
                              runtimePorts: restoredPorts,
                              runtimeNetworks: restoredNetworks,
                              expectedCatalogImage: nextImage,
                              beforeRollbackId,
                              restoredId,
                              beforeRollbackRunning,
                              restoredState: restored?.State || restored?.state,
                              restoredRunning,
                              failure: failure.textContent,
                            }};
                            rollbackVerified = entries.find(entry => entry.id === appId)?.package?.image === nextImage
                              && entries.find(entry => entry.id === appId)?.package?.deployment?.ports?.[0]?.host_port === revisedPublishedPort
                              && entries.find(entry => entry.id === appId)?.package?.deployment?.networks?.[0]?.name === editedNetwork
                              && (!revisedVolume || (restoredDeployment?.volumes?.[0]?.name === revisedVolume.name
                                && restoredDeployment?.volumes?.[0]?.mount_path === revisedVolume.mount_path
                                && restoredMounts.length > 2))
                              && restoredPorts.includes(String(revisedPublishedPort))
                              && restoredNetworks.includes(editedNetwork)
                              && Boolean(restoredId && restoredId === beforeRollbackId)
                              && restoredRunning === beforeRollbackRunning;
                            if (rollbackVerified) break;
                          }}
                          window.confirm = () => false;
                          if (!rollbackVerified) throw new Error(`Failed live image replacement did not restore the prior workload and catalog: ${{JSON.stringify(rollbackObservation)}}`);
                          const returnToApps = [...document.querySelectorAll('#plugin-page form.manager-form button')]
                            .find(button => button.textContent.trim() === 'Cancel');
                          returnToApps?.click();
                        }}
                        let createStackAfterUpdate = null;
                        for (let attempt = 0; attempt < 120; attempt += 1) {{
                          createStackAfterUpdate = [...document.querySelectorAll('#plugin-page button')]
                            .find(button => button.textContent.trim() === '+ Create stack');
                          if (createStackAfterUpdate) break;
                          await delay(100);
                        }}
                        if (!createStackAfterUpdate) {{
                          const pageState = {{
                            pageText: document.querySelector('#plugin-page')?.innerText.slice(0, 1200) ?? null,
                            forms: [...document.querySelectorAll('#plugin-page form')]
                              .map(form => form.innerText.slice(0, 500)).slice(0, 4),
                            buttons: [...document.querySelectorAll('#plugin-page button')]
                              .map(button => button.textContent.trim()).filter(Boolean).slice(0, 30),
                          }};
                          throw new Error(`Create stack action did not return after image update; page state: ${{JSON.stringify(pageState)}}`);
                        }}
                        createStackAfterUpdate.click();
                        await delay(100);
                        const stackForm = document.querySelector('#plugin-page form.manager-form');
                        stackForm.elements.id.value = 'browser-ui-container-stack-e2e';
                        stackForm.elements.name.value = 'Browser UI container stack';
                        // The prior guided definition update moved this workload to editedNetwork.
                        // A stack must include every network declared by each workload.
                        stackForm.elements.networks.value = editedNetwork;
                        stackForm.elements.networks.dispatchEvent(new Event('input', {{bubbles: true}}));
                        stackForm.elements.app_ids.options[0].selected = true;
                        stackForm.requestSubmit();
                        let stackCreated = false;
                        for (let attempt = 0; attempt < 20; attempt += 1) {{
                          await delay(250);
                          stackCreated = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                            .some(card => card.textContent.includes('Browser UI container stack'));
                          if (stackCreated) break;
                        }}
                        const createdStackCard = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                          .find(card => card.textContent.includes('Browser UI container stack'));
                        const editStack = [...(createdStackCard?.querySelectorAll('button') || [])]
                          .find(button => button.textContent.trim() === 'Edit stack');
                        if (!editStack || editStack.disabled) {{
                          const runtimeOperationsResponse = await request(
                            `/api/v1/plugins/${{runtimePlugin}}/operations`,
                          );
                          const runtimeOperationsBody = await runtimeOperationsResponse.text();
                          const stackRecordsResponse = await request(
                            '/api/v1/plugins/apps.core/operations/list_stacks', {{
                              method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                            }}
                          );
                          const stackRecordsBody = await stackRecordsResponse.text();
                          const remainingStackForm = document.querySelector('#plugin-page form.manager-form');
                          const formState = remainingStackForm ? {{
                            valid: remainingStackForm.checkValidity(),
                            fields: [...remainingStackForm.elements].map(field => ({{
                              name: field.name,
                              value: field.value,
                              required: field.required,
                              valid: field.validity?.valid ?? null,
                              valueMissing: field.validity?.valueMissing ?? null,
                              patternMismatch: field.validity?.patternMismatch ?? null,
                              selected: field.options ? [...field.selectedOptions].map(option => option.value) : null,
                            }})),
                          }} : null;
                          let runtimeOperationIds = null;
                          try {{
                            runtimeOperationIds = JSON.parse(runtimeOperationsBody)
                              .map(operation => operation.id);
                          }} catch {{}}
                          const visibleAlerts = [...document.querySelectorAll('#plugin-page .ui-alert:not([hidden])')]
                            .map(alert => alert.innerText.slice(0, 500));
                          throw new Error(`Stack edit action unavailable: ${{JSON.stringify({{
                            stackCreated,
                            stackCardFound: Boolean(createdStackCard),
                            stackCardText: createdStackCard?.innerText.slice(0, 500) ?? null,
                            editButtonFound: Boolean(editStack),
                            editButtonDisabled: editStack?.disabled ?? null,
                            editButtonTitle: editStack?.title ?? null,
                            formState,
                            visibleAlerts,
                            pageText: document.querySelector('#plugin-page')?.innerText.slice(0, 1200) ?? null,
                            stackRecordsStatus: stackRecordsResponse.status,
                            stackRecordsBody: stackRecordsBody.slice(0, 800),
                            runtimePlugin,
                            runtimeOperationsStatus: runtimeOperationsResponse.status,
                            runtimeOperationIds,
                            runtimeOperationsBody: runtimeOperationsBody.slice(0, 800),
                          }})}}`);
                        }}
                        editStack.click();
                        await delay(100);
                        const editStackForm = document.querySelector('#plugin-page form.manager-form');
                        if (!editStackForm || editStackForm.elements.id.readOnly !== true
                          || editStackForm.elements.id.value !== 'browser-ui-container-stack-e2e'
                          || ![...editStackForm.elements.app_ids.options]
                            .some(option => option.value === appId && option.selected)) {{
                          throw new Error('Stack editor did not preserve immutable identity and membership');
                        }}
                        editStackForm.elements.name.value = 'Browser UI edited stack';
                        editStackForm.elements.networks.value = editedNetwork;
                        editStackForm.elements.networks.dispatchEvent(new Event('input', {{bubbles: true}}));
                        editStackForm.requestSubmit();
                        let stackEdited = false;
                        for (let attempt = 0; attempt < 20; attempt += 1) {{
                          await delay(250);
                          stackEdited = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                            .some(card => card.textContent.includes('Browser UI edited stack'));
                          if (stackEdited) break;
                        }}
                        const editedStackState = await request('/api/v1/plugins/apps.core/operations/list_stacks', {{
                          method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                        }});
                        const editedStackRecord = editedStackState.ok
                          ? (await editedStackState.json()).find(stack => stack.id === 'browser-ui-container-stack-e2e')
                          : null;
                        stackEdited = stackEdited && editedStackRecord?.networks?.length === 1
                          && editedStackRecord.networks[0] === editedNetwork
                          && editedStackRecord.app_ids.includes(appId);
                        if (!stackEdited) throw new Error(`Stack editor did not persist the network/name change: ${{JSON.stringify({{
                          editedStackRecord,
                          pageText: document.querySelector('#plugin-page')?.innerText.slice(0, 1200) ?? null,
                          visibleStackCards: [...document.querySelectorAll('#plugin-page .app-manager-card')]
                            .filter(card => card.textContent.toLowerCase().includes('stack'))
                            .map(card => ({{text: card.textContent.slice(0, 320), buttons: [...card.querySelectorAll('button')].map(button => button.textContent.trim())}})),
                        }})}}`);
                        // Exercise the graphical lifecycle controls, rather than only creating a
                        // stack through the API.  The state check is performed through the same
                        // capability-gated runtime query a normal administrator would use.
                        const stackCard = [...document.querySelectorAll('#plugin-page .app-manager-card')]
                          .find(card => card.textContent.includes('Browser UI edited stack'));
                        const runtimeState = async () => {{
                          const listed = await request(`/api/v1/plugins/${{runtimePlugin}}/operations/list`, {{
                            method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                          }});
                          if (!listed.ok) return null;
                          const output = String((await listed.json()).output || '');
                          return output.split('\\n').filter(Boolean).some(line => {{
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
                        const stoppedViaUi = stackCreated && stackEdited && await runStackControl('Stop', false);
                        const startedViaUi = stoppedViaUi && await runStackControl('Start', true);
                        const restartedViaUi = startedViaUi && await runStackControl('Restart', true);
                        const manageWorkloads = stackCard && [...stackCard.querySelectorAll('button')]
                          .find(button => button.textContent.trim() === 'Manage workloads');
                        if (!manageWorkloads) throw new Error(`Stack workload management action did not render: ${{JSON.stringify({{
                          stackCreated, stackEdited,
                          stackText: stackCard?.textContent ?? null,
                          stackButtons: [...(stackCard?.querySelectorAll('button') || [])].map(button => button.textContent.trim()),
                          visibleStackCards: [...document.querySelectorAll('#plugin-page .app-manager-card')]
                            .filter(card => card.textContent.toLowerCase().includes('stack'))
                            .map(card => ({{text: card.textContent.slice(0, 320), buttons: [...card.querySelectorAll('button')].map(button => button.textContent.trim())}})),
                        }})}}`);
                        manageWorkloads.click();
                        await delay(100);
                        const decommission = document.querySelector('#plugin-page details.manager-danger-zone');
                        decommission?.querySelector('summary')?.click();
                        const acknowledgeRemoval = decommission?.querySelector('input[name="acknowledge"]');
                        const removeConfirmation = decommission?.querySelector('input[name="confirmation"]');
                        const networkConfirmation = decommission?.querySelector('input[name="network-confirmation"]');
                        const purgeManagedData = decommission?.querySelector('input[name="purge-managed-data"]');
                        const purgePromptAvailable = Boolean(purgeManagedData && !purgeManagedData.disabled);
                        const networkConfirmationRequired = Boolean(networkConfirmation?.required
                          && networkConfirmation.placeholder === `REMOVE NETWORKS ${{editedNetwork}}`);
                        if (!acknowledgeRemoval || !removeConfirmation || !networkConfirmationRequired || !purgePromptAvailable) {{
                          throw new Error('Stack decommission did not render its explicit network and managed-volume confirmations');
                        }}
                        acknowledgeRemoval.checked = true;
                        acknowledgeRemoval.dispatchEvent(new Event('change', {{bubbles: true}}));
                        removeConfirmation.value = 'REMOVE STACK browser-ui-container-stack-e2e';
                        removeConfirmation.dispatchEvent(new Event('input', {{bubbles: true}}));
                        networkConfirmation.value = `REMOVE NETWORKS ${{editedNetwork}}`;
                        networkConfirmation.dispatchEvent(new Event('input', {{bubbles: true}}));
                        purgeManagedData.checked = true;
                        purgeManagedData.dispatchEvent(new Event('change', {{bubbles: true}}));
                        const purgeConfirmation = decommission.querySelector('input[name="purge-confirmation"]');
                        const purgeConfirmationRequired = Boolean(purgeConfirmation && !purgeConfirmation.hidden && purgeConfirmation.required);
                        if (!purgeConfirmationRequired) throw new Error('Data purge did not request its separate typed confirmation');
                        purgeConfirmation.value = 'PURGE STACK DATA browser-ui-container-stack-e2e';
                        purgeConfirmation.dispatchEvent(new Event('input', {{bubbles: true}}));
                        const removeWorkloads = [...decommission.querySelectorAll('button')]
                          .find(button => button.textContent.trim() === 'Remove workloads and stack');
                        if (!removeWorkloads) throw new Error('Stack decommission action did not render');
                        removeWorkloads.click();
                        let decommissionedViaUi = false;
                        let stackStateAfterDecommission = null;
                        let workloadStateAfterDecommission = null;
                        for (let attempt = 0; attempt < 60; attempt += 1) {{
                          [stackStateAfterDecommission, workloadStateAfterDecommission] = await Promise.all([
                            request('/api/v1/plugins/apps.core/operations/list_stacks', {{
                              method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                            }}),
                            request(`/api/v1/plugins/${{runtimePlugin}}/operations/list`, {{
                              method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                            }})
                          ]);
                          const stacks = stackStateAfterDecommission.ok ? await stackStateAfterDecommission.json() : [];
                          const workloadOutput = workloadStateAfterDecommission.ok
                            ? String((await workloadStateAfterDecommission.json()).output || '') : '';
                          const workloadRemains = workloadOutput.split('\\n').filter(Boolean).some(line => {{
                            try {{
                              const record = JSON.parse(line);
                              return String(record.Names || record.names || record.Name || record.name || '').includes(appId);
                            }} catch {{ return false; }}
                          }});
                          decommissionedViaUi = purgePromptAvailable && purgeConfirmationRequired
                            && stackStateAfterDecommission.ok && workloadStateAfterDecommission.ok
                            && !stacks.some(stack => stack.id === 'browser-ui-container-stack-e2e')
                            && !workloadRemains;
                          if (decommissionedViaUi) break;
                          await delay(250);
                        }}
                        const cleanup = [];
                        const catalogAfterDecommission = await request('/api/v1/plugins/apps.core/operations/list_catalog', {{
                          method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                        }});
                        if (!catalogAfterDecommission.ok) throw new Error('Could not inspect the decommissioned app catalog entry');
                        let decommissionedEntry = (await catalogAfterDecommission.json()).find(entry => entry.id === appId);
                        const retainedVolumes = decommissionedEntry?.package?.deployment?.volumes || [];
                        if (retainedVolumes.length) {{
                          const elevation = await request('/api/v1/auth/host-access-token/challenge', {{
                            method: 'POST', headers: {{'content-type': 'application/json'}},
                            body: JSON.stringify({{password: {json.dumps(password)}}})
                          }});
                          if (!elevation.ok) throw new Error(`Could not elevate to retire test volume declarations (${{elevation.status}})`);
                          const elevationResult = await elevation.json();
                          if (!elevationResult.token || elevationResult.requires_passkey) {{
                            throw new Error('The browser fixture cannot complete administrator volume-retirement elevation');
                          }}
                          for (const volume of retainedVolumes) {{
                            const volumeName = volume?.name;
                            if (typeof volumeName !== 'string' || !volumeName) throw new Error('Decommissioned catalog contains an invalid managed volume name');
                            const retirement = await request(`/api/v1/apps/catalog/${{encodeURIComponent(appId)}}/volumes/${{encodeURIComponent(volumeName)}}/retire`, {{
                              method: 'POST',
                              headers: {{
                                'content-type': 'application/json',
                                'x-homekhelper-host-access-token': elevationResult.token
                              }},
                              body: JSON.stringify({{
                                request_id: crypto.randomUUID(),
                                expected_entry: decommissionedEntry,
                                confirmation: `RETIRE MANAGED VOLUME ${{appId}}/${{volumeName}}`
                              }})
                            }});
                            if (!retirement.ok) {{
                              throw new Error(`Could not retire test volume ${{appId}}/${{volumeName}} (${{retirement.status}}): ${{(await retirement.text()).slice(0, 500)}}`);
                            }}
                            decommissionedEntry = (await retirement.json()).entry;
                          }}
                        }}
                        const removeCatalog = decommissionedEntry
                          ? await request('/api/v1/plugins/apps.core/operations/remove_catalog', {{
                              method: 'POST', headers: {{'content-type': 'application/json'}}, body: JSON.stringify({{id: appId}})
                            }})
                          : null;
                        cleanup.push(removeCatalog?.status ?? 200);
                        const networksAfterDecommission = await request(`/api/v1/plugins/${{runtimePlugin}}/operations/list_networks`, {{
                          method: 'POST', headers: {{'content-type': 'application/json'}}, body: '{{}}'
                        }});
                        const networkOutputAfterDecommission = networksAfterDecommission.ok
                          ? String((await networksAfterDecommission.json()).output || '') : '';
                        const decommissionNetworkRemoved = networksAfterDecommission.ok
                          && !networkOutputAfterDecommission.split('\\n').filter(Boolean).some(line => {{
                            try {{ return JSON.parse(line).Name === editedNetwork; }} catch {{ return false; }}
                          }});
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
                        const appsNavigationAfterHome = [...document.querySelectorAll('#nav button')]
                          .find(button => button.getAttribute('aria-label') === 'Apps');
                        if (!appsNavigationAfterHome) throw new Error('Apps navigation did not render after returning Home');
                        appsNavigationAfterHome.click();
                        for (let attempt = 0; attempt < 50; attempt += 1) {{
                          if (document.querySelector('#plugin-page .apps-manager')) break;
                          await delay(100);
                        }}
                        if (!document.querySelector('#plugin-page .apps-manager')) {{
                          throw new Error(`Apps manager did not render after returning Home (title=${{document.querySelector('#page-title')?.textContent.trim() || 'unknown'}})`);
                        }}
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
                        window.confirm = previousConfirm;
                        return JSON.stringify({{deployed, deploymentConfirmationShown, rejectedBeforeMutation: Boolean(nextImage) ? rejectedBeforeMutation : false, imageUpdated, deploymentEditApplied, rollbackVerified, stackCreated, stackEdited, stoppedViaUi, startedViaUi, restartedViaUi, networkConfirmationRequired, purgePromptAvailable, purgeConfirmationRequired, decommissionedViaUi, decommissionNetworkRemoved, cleanup, exposureBlocked, exposureRemoved: exposureRemoved.status}});
                    }})()""",
                )
            )
            expected_container_flow = {
                "deployed": True,
                "deploymentConfirmationShown": True,
                "rejectedBeforeMutation": bool(CONTAINER_UPDATE_IMAGE),
                "imageUpdated": bool(CONTAINER_UPDATE_IMAGE),
                "deploymentEditApplied": bool(CONTAINER_UPDATE_IMAGE),
                "rollbackVerified": bool(CONTAINER_UPDATE_IMAGE and CONTAINER_ROLLBACK_IMAGE),
                "stackCreated": True,
                "stackEdited": True,
                "stoppedViaUi": True,
                "startedViaUi": True,
                "restartedViaUi": True,
                "networkConfirmationRequired": True,
                "purgePromptAvailable": CONTAINER_RUNTIME != "apple_container",
                "purgeConfirmationRequired": CONTAINER_RUNTIME != "apple_container",
                "decommissionedViaUi": CONTAINER_RUNTIME != "apple_container",
                "decommissionNetworkRemoved": CONTAINER_RUNTIME != "apple_container",
                "cleanup": [200],
                "exposureBlocked": True,
                "exposureRemoved": 200,
            }
            if container_flow != expected_container_flow:
                raise RuntimeError(f"container browser flow failed: {container_flow}")
            if CONTAINER_RUNTIME in {"docker", "podman"}:
                compose_prefix = "browser-compose-candidate-e2e"
                compose_web_id = f"{compose_prefix}-web"
                compose_hostname = "compose-candidate-e2e.homekhelper.test"
                compose_imported = False
                try:
                    stale_cleanup = json.loads(
                        evaluate(
                            devtools,
                            cleanup_compose_browser_expression(compose_prefix, CONTAINER_RUNTIME),
                        )
                    )
                    if not stale_cleanup["clean"]:
                        raise RuntimeError(f"stale Compose fixture cleanup failed: {stale_cleanup}")

                    compose_imported = True
                    imported = json.loads(
                        evaluate(
                            devtools,
                            compose_browser_expression(
                                stage="import",
                                prefix=compose_prefix,
                                service="web",
                                image=CONTAINER_IMAGE,
                                host_port=28483,
                                runtime=CONTAINER_RUNTIME,
                            ),
                        )
                    )
                    if imported != {
                        "catalogImported": True,
                        "launcherAbsent": True,
                        "runtimeInspectable": True,
                    }:
                        raise RuntimeError(f"Compose catalog import did not remain non-deploying: {imported}")

                    deployed = json.loads(
                        evaluate(
                            devtools,
                            compose_browser_expression(
                                stage="deploy",
                                prefix=compose_prefix,
                                service="web",
                                image=CONTAINER_IMAGE,
                                host_port=28483,
                                runtime=CONTAINER_RUNTIME,
                                publish_proxy=True,
                            ),
                        )
                    )
                    if (
                        deployed["catalogImage"] != CONTAINER_IMAGE
                        or deployed["launcher"] != "https://compose-candidate-e2e.homekhelper.test/"
                        or deployed["routeId"] != f"{compose_web_id}-vpn"
                        or deployed["routePort"] != 28483
                        or not deployed["runtimePresent"]
                        or compose_web_id not in deployed["stackMembers"]
                    ):
                        raise RuntimeError(f"Compose import-to-deploy state mismatch: {deployed}")
                    verify_compose_caddy_route(compose_hostname, 28483)

                    updated_image = CONTAINER_UPDATE_IMAGE or CONTAINER_IMAGE
                    updated = json.loads(
                        evaluate(
                            devtools,
                            compose_browser_expression(
                                stage="update",
                                prefix=compose_prefix,
                                service="web",
                                image=updated_image,
                                host_port=28484,
                                runtime=CONTAINER_RUNTIME,
                            ),
                        )
                    )
                    if updated["catalogImage"] != updated_image or updated["routePort"] != 28484:
                        raise RuntimeError(f"Compose image/port update did not reconcile: {updated}")
                    verify_compose_caddy_route(compose_hostname, 28484)

                    removed = json.loads(
                        evaluate(
                            devtools,
                            compose_browser_expression(
                                stage="remove",
                                prefix=compose_prefix,
                                service="replacement",
                                image=CONTAINER_IMAGE,
                                host_port=28485,
                                runtime=CONTAINER_RUNTIME,
                                remove_service=compose_web_id,
                            ),
                        )
                    )
                    if not removed["removed"] or compose_web_id in removed["stackMembers"]:
                        raise RuntimeError(f"Compose removal retained a workload or stack member: {removed}")
                    route_config = Path("/etc/caddy/Caddyfile.d/homekhelper.caddy").read_text(
                        encoding="utf-8"
                    )
                    if compose_hostname in route_config:
                        raise RuntimeError("Compose removal left its Caddy route installed")
                    print(
                        "Verified-candidate Compose import, deploy, image/port update, live Caddy routing, and service removal passed.",
                        file=sys.stderr,
                        flush=True,
                    )
                finally:
                    if compose_imported:
                        primary_error = sys.exc_info()[1]
                        if primary_error is not None:
                            print(
                                "Compose CDP network events: "
                                + json.dumps(compose_browser_network_events(devtools), separators=(",", ":")),
                                file=sys.stderr,
                                flush=True,
                            )
                        try:
                            cleanup = json.loads(
                                evaluate(
                                    devtools,
                                    cleanup_compose_browser_expression(compose_prefix, CONTAINER_RUNTIME),
                                )
                            )
                            if not cleanup["clean"]:
                                raise RuntimeError(f"Compose browser fixture cleanup failed: {cleanup}")
                            remaining_config = Path("/etc/caddy/Caddyfile.d/homekhelper.caddy").read_text(
                                encoding="utf-8"
                            )
                            if compose_hostname in remaining_config:
                                raise RuntimeError("Compose cleanup left its Caddy route installed")
                        except Exception as cleanup_error:
                            if primary_error is None:
                                raise
                            print(
                                f"Compose browser fixture cleanup also failed after the primary test error: {cleanup_error}",
                                file=sys.stderr,
                                flush=True,
                            )
        print("Browser UI VM integration test passed.")
    finally:
        cleanup_chromium_session(
            devtools,
            process,
            [(profile, "browser"), (archive_download_directory, "archive")],
            primary_error_active=sys.exc_info()[0] is not None,
        )


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test-temp-paths"]:
        self_test_ui_temporary_directories()
    elif sys.argv[1:]:
        raise SystemExit(f"unexpected arguments: {' '.join(sys.argv[1:])}")
    else:
        main()
