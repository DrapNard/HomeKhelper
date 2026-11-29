#!/usr/bin/env python3
"""Exercise per-workload removal and managed-volume retention/purge in a disposable VM.

The test uses real Docker or Podman workloads, but it never formats or mounts a disk. Its only
filesystem writes are unique marker files inside HomeKhelper's managed container-volume root.
Run this inside a disposable Debian 13 KVM guest with the HomeKhelper browser UI already running.
"""

from __future__ import annotations

import json
import http.cookiejar
import os
from pathlib import Path
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ui_browser_vm_e2e as browser  # noqa: E402


BASE_URL = os.environ.get("HOMEKHELPER_UI_BASE_URL", "http://127.0.0.1:9080")
USERNAME = os.environ.get("HOMEKHELPER_UI_USERNAME", "integration-admin")
PASSWORD = os.environ["HOMEKHELPER_UI_PASSWORD"]
RUNTIME = os.environ.get("HOMEKHELPER_UI_CONTAINER_RUNTIME", "docker")
IMAGE = os.environ["HOMEKHELPER_UI_CONTAINER_IMAGE"]
GATE = os.environ.get("HOMEKHELPER_RUN_CONTAINER_REMOVAL_UI_VM_E2E")
TOKEN = secrets.token_hex(6)
VOLUME = "remove-e2e-data"
RETAINED_VOLUME = "remove-e2e-sibling"
MOUNT_PATH = "/homekhelper-e2e-data"
MANAGED_ROOT = Path("/var/lib/homekhelper-privileged/containers")
CASES = (
    ("retain", False),
    ("purge", True),
)


def checked(arguments: list[str], *, timeout: int = 30) -> str:
    return subprocess.run(
        arguments,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    ).stdout


class Api:
    def __init__(self) -> None:
        self.csrf = ""
        self.elevation = ""
        self.client = None
        import urllib.request

        self.client = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        )
        login = self.request(
            "POST", "/api/v1/auth/login", {"username": USERNAME, "password": PASSWORD}
        )
        self.csrf = str(login.get("csrf_token", ""))
        if not self.csrf:
            raise RuntimeError("could not establish a CSRF-bound administrator session")

    def request(self, method: str, path: str, payload: dict | None = None) -> dict | list:
        import urllib.error
        import urllib.request

        headers = {"content-type": "application/json"}
        if self.csrf:
            headers["x-csrf-token"] = self.csrf
        if self.elevation:
            headers["x-homekhelper-host-access-token"] = self.elevation
        body = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
        request = urllib.request.Request(
            BASE_URL.rstrip("/") + path, data=body, headers=headers, method=method
        )
        try:
            with self.client.open(request, timeout=30) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", "replace")
            raise RuntimeError(f"{method} {path} returned HTTP {error.code}: {detail}") from error
        return json.loads(raw) if raw else {}

    def operation(self, plugin: str, operation: str, payload: dict) -> dict | list:
        return self.request(
            "POST", f"/api/v1/plugins/{plugin}/operations/{operation}", payload
        )

    def retire_catalog_volume(self, identifier: str, volume_name: str) -> None:
        import urllib.parse

        challenge = self.request(
            "POST", "/api/v1/auth/host-access-token/challenge", {"password": PASSWORD}
        )
        self.elevation = str(challenge.get("token", ""))
        if not self.elevation:
            raise RuntimeError("could not refresh the short-lived host access token")
        catalog = self.operation("apps.core", "list_catalog", {})
        entry = next((item for item in catalog if item.get("id") == identifier), None)
        if entry is None:
            raise RuntimeError(
                f"catalog entry disappeared before retiring {identifier}/{volume_name}"
            )
        result = self.request(
            "POST",
            "/api/v1/apps/catalog/"
            f"{urllib.parse.quote(identifier, safe='')}/volumes/"
            f"{urllib.parse.quote(volume_name, safe='')}/retire",
            {
                "request_id": str(uuid.uuid4()),
                "expected_entry": entry,
                "confirmation": f"RETIRE MANAGED VOLUME {identifier}/{volume_name}",
            },
        )
        if result.get("phase") != "complete":
            raise RuntimeError(f"managed-volume retirement did not complete: {result}")

    def logout(self) -> None:
        if self.csrf:
            self.request("POST", "/api/v1/auth/logout", {})
            self.csrf = ""
            self.elevation = ""


def runtime_plugin() -> str:
    return f"containers.{RUNTIME}"


def app_id(case: str) -> str:
    return f"remove-{case}-{TOKEN}"


def app_entry(case: str) -> dict:
    identifier = app_id(case)
    network = fixture_stack(case)["network"]
    return {
        "manifest_version": 1,
        "id": identifier,
        "name": f"Removal E2E {case} {TOKEN}",
        "runtime": RUNTIME,
        "description": "Disposable managed-volume removal test workload.",
        "package": {
            "format_version": 1,
            "image": IMAGE,
            "deployment": {
                "ports": [],
                "volumes": [
                    {"name": VOLUME, "mount_path": MOUNT_PATH},
                    {
                        "name": RETAINED_VOLUME,
                        "mount_path": f"{MOUNT_PATH}-sibling",
                    },
                ],
                "networks": [{"name": network, "exposure": "internal"}],
                "secret_environment": [],
                "requested_capabilities": [],
                "privileged_access": [],
                "launcher": None,
            },
        },
    }


def fixture_stack(case: str) -> dict:
    identifier = app_id(case)
    return {
        "manifest_version": 1,
        "id": f"remove-stack-{case}-{TOKEN}",
        "name": f"Removal E2E {case} {TOKEN}",
        "runtime": RUNTIME,
        "app_ids": [identifier],
        "network": f"remove-net-{case}-{TOKEN}",
        "enabled": True,
    }


def create_fixture(api: Api, case: str) -> dict[str, Path]:
    entry = app_entry(case)
    stack = fixture_stack(case)
    identifier = entry["id"]
    managed_path = MANAGED_ROOT / identifier / VOLUME
    retained_path = MANAGED_ROOT / identifier / RETAINED_VOLUME
    for path in (managed_path, retained_path):
        if path.exists() or path.is_symlink():
            raise RuntimeError(f"refusing to reuse pre-existing managed path {path}")
    api.operation("apps.core", "upsert_catalog", entry)
    api.operation(
        "apps.core",
        "upsert",
        {
            "id": identifier,
            "name": entry["name"],
            "url": "http://127.0.0.1:1/",
            "embed_url": None,
            "icon": None,
            "enabled": True,
        },
    )
    api.operation(runtime_plugin(), "ensure_network", {"id": stack["network"]})
    api.operation(
        runtime_plugin(),
        "create",
        {
            "id": identifier,
            "image": IMAGE,
            "ports": [],
            "volumes": entry["package"]["deployment"]["volumes"],
            "devices": [],
            "secret_environment": [],
            "network": stack["network"],
        },
    )
    api.operation(runtime_plugin(), "start", {"id": identifier})
    api.operation("apps.core", "upsert_stack", stack)
    if not managed_path.is_dir() or managed_path.is_symlink():
        raise RuntimeError(f"runtime did not create the expected managed volume {managed_path}")
    marker = managed_path / "removal-e2e-marker.txt"
    marker.write_text(f"HomeKhelper {case} {TOKEN}\n", encoding="utf-8")
    retained_marker = retained_path / "removal-e2e-marker.txt"
    retained_marker.write_text(f"Retained sibling {case} {TOKEN}\n", encoding="utf-8")
    return {"selected": marker, "sibling": retained_marker}


def assert_fixture_absent(api: Api, case: str) -> None:
    identifier = app_id(case)
    stack_id = fixture_stack(case)["id"]
    managed_path = MANAGED_ROOT / identifier
    if managed_path.exists() or managed_path.is_symlink():
        raise RuntimeError(f"refusing to reuse pre-existing managed path {managed_path}")
    for operation in ("list", "list_catalog"):
        rows = api.operation("apps.core", operation, {})
        if any(row.get("id") == identifier for row in rows):
            raise RuntimeError(f"refusing to replace an existing application fixture {identifier}")
    if any(row.get("id") == stack_id for row in api.operation("apps.core", "list_stacks", {})):
        raise RuntimeError(f"refusing to replace an existing stack fixture {stack_id}")


def click_remove_from_ui(case: str, purge: bool) -> dict:
    identifier = app_id(case)
    stack_name = fixture_stack(case)["name"]
    profile = Path(f"/tmp/homekhelper-container-removal-ui-{TOKEN}-{case}")
    reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    reservation.bind(("127.0.0.1", 0))
    debug_port = reservation.getsockname()[1]
    reservation.close()
    process, browser_stderr = browser.start_chromium(profile, debug_port, BASE_URL)
    devtools = None
    try:
        devtools = browser.connect_browser(
            process,
            debug_port,
            BASE_URL,
            browser_stderr,
            "container removal Chromium DevTools endpoint did not start",
        )
        devtools.command("Page.enable")
        browser.navigate_browser(devtools, process, browser_stderr, BASE_URL)
        login = json.loads(
            browser.evaluate(
                devtools,
                f"""(async () => {{
                  const response = await fetch('/api/v1/auth/login', {{
                    method:'POST', headers:{{'content-type':'application/json'}},
                    body:JSON.stringify({{username:{json.dumps(USERNAME)},password:{json.dumps(PASSWORD)}}})
                  }});
                  return JSON.stringify({{status:response.status,session:await response.json()}});
                }})()""",
            )
        )
        if login["status"] != 200 or not login["session"].get("csrf_token"):
            raise RuntimeError("browser failed to establish the authenticated UI session")
        browser.evaluate(
            devtools,
            f"sessionStorage.setItem('homekhelper.csrf',{json.dumps(login['session']['csrf_token'])})",
        )
        browser.navigate_browser(devtools, process, browser_stderr, BASE_URL)
        expression = f"""(async () => {{
          const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
          const csrf = sessionStorage.getItem('homekhelper.csrf');
          const request = (url, options = {{}}) => fetch(url, {{
            ...options, credentials:'same-origin',
            headers:{{'x-csrf-token':csrf,...(options.headers || {{}})}}
          }});
          const failures = [];
          const appsTab = [...document.querySelectorAll('#nav button')]
            .find(button => button.getAttribute('aria-label') === 'Apps');
          if (!appsTab) throw new Error('Apps workspace navigation was not rendered');
          // The shell initializes plugin visibility asynchronously after login. Let that
          // server-backed capability snapshot settle before Apps derives runtime controls.
          await delay(1000);
          appsTab.click();
          await delay(350);
          let stackCard = null;
          for (let attempt = 0; attempt < 50; attempt++) {{
            stackCard = [...document.querySelectorAll('#plugin-page .app-manager-card')]
              .find(card => card.textContent.includes({json.dumps(stack_name)})
                && [...card.querySelectorAll('button')]
                  .some(button => button.textContent.trim() === 'Manage workloads'));
            if (stackCard) break;
            await delay(100);
          }}
          if (!stackCard) throw new Error('temporary stack fixture was not rendered');
          const manage = [...stackCard.querySelectorAll('button')]
            .find(button => button.textContent.trim() === 'Manage workloads');
          if (!manage) throw new Error('Manage workloads action was unavailable');
          manage.click();
          let workloadCard = null;
          let removeApp = null;
          for (let attempt = 0; attempt < 50; attempt++) {{
            await delay(100);
            workloadCard = [...document.querySelectorAll('#plugin-page .manager-stack-workload')]
              .find(card => card.textContent.includes({json.dumps(identifier)}));
            removeApp = [...(workloadCard?.querySelectorAll('button') || [])]
              .find(button => button.textContent.trim() === 'Remove app');
            if (removeApp && !removeApp.disabled) break;
          }}
          if (!removeApp || removeApp.disabled) {{
            const operationResponse = await request('/api/v1/plugins/{runtime_plugin()}/operations');
            const descriptors = operationResponse.ok ? await operationResponse.json() : [];
            const operationIds = descriptors.map(operation => operation.id);
            const stackResponse = await request('/api/v1/plugins/apps.core/operations/list_stacks', {{
              method:'POST',headers:{{'content-type':'application/json'}},body:'{{}}'
            }});
            const currentStacks = stackResponse.ok ? await stackResponse.json() : [];
            const currentStack = currentStacks.find(item => item.id === {json.dumps(fixture_stack(case)['id'])});
            const pluginResponse = await request('/api/v1/plugins');
            const visiblePlugins = pluginResponse.ok ? await pluginResponse.json() : [];
            const runtimeVisible = visiblePlugins.some(item => item.id === {json.dumps(runtime_plugin())});
            const controls = [...(workloadCard?.querySelectorAll('button') || [])]
              .map(button => `${{button.textContent.trim()}}=${{button.disabled}}`);
            throw new Error(`individual workload removal action unavailable (title=${{removeApp?.title}}, stackRuntime=${{currentStack?.runtime}}, runtimeVisible=${{runtimeVisible}}, operations=${{JSON.stringify(operationIds)}}, controls=${{JSON.stringify(controls)}}): ${{workloadCard?.textContent || 'workload card not rendered'}}`);
          }}
          removeApp.click();
          await delay(100);
          const acknowledgement = document.querySelector('#plugin-page input[type="checkbox"]');
          const removeConfirmation = [...document.querySelectorAll('#plugin-page input')]
            .find(input => input.placeholder === {json.dumps(f"REMOVE APPLICATION {identifier}")});
          const purgeCheckbox = [...document.querySelectorAll('#plugin-page label.checkbox-field')]
            .find(label => label.textContent.includes('Permanently delete selected managed volumes'))
            ?.querySelector('input[type="checkbox"]');
          if (!acknowledgement || !removeConfirmation || !purgeCheckbox)
            throw new Error('individual removal editor did not render both confirmation choices');
          acknowledgement.checked = true;
          acknowledgement.dispatchEvent(new Event('change', {{bubbles:true}}));
          removeConfirmation.value = `REMOVE APPLICATION ${{{json.dumps(identifier)}}}`;
          removeConfirmation.dispatchEvent(new Event('input', {{bubbles:true}}));
          const volumeCheckboxes = [...document.querySelectorAll('#plugin-page input[name="purge-volume"]')];
          const volumeCheckbox = volumeCheckboxes.find(input => input.value === {json.dumps(VOLUME)});
          const siblingCheckbox = volumeCheckboxes.find(input => input.value === {json.dumps(RETAINED_VOLUME)});
          if (!volumeCheckbox || !siblingCheckbox || volumeCheckboxes.length !== 2
              || volumeCheckbox.checked || siblingCheckbox.checked)
            throw new Error('both managed volumes must be visible and retained by default');
          if ({str(purge).lower()}) {{
            if (purgeCheckbox.disabled) throw new Error('declared managed-volume purge was disabled');
            purgeCheckbox.checked = true;
            purgeCheckbox.dispatchEvent(new Event('change', {{bubbles:true}}));
            const volumeSelection = [...document.querySelectorAll('#plugin-page section.manager-form')]
              .find(section => section.textContent.includes('Choose data to permanently delete'));
            if (!volumeSelection || volumeSelection.hidden)
              throw new Error('purge target list did not appear after opting in');
            if (siblingCheckbox.checked)
              throw new Error('purge unexpectedly selected the sibling volume');
            volumeCheckbox.checked = true;
            volumeCheckbox.dispatchEvent(new Event('change', {{bubbles:true}}));
            const selectedVolumes = [...document.querySelectorAll('#plugin-page input[name="purge-volume"]')]
              .filter(input => input.checked).map(input => input.value);
            if (JSON.stringify(selectedVolumes) !== JSON.stringify([{json.dumps(VOLUME)}]))
              throw new Error(`purge target selection was not exact: ${{JSON.stringify(selectedVolumes)}}`);
            const purgeConfirmation = [...document.querySelectorAll('#plugin-page input')]
              .find(input => input.placeholder === {json.dumps(f"PURGE VOLUMES {VOLUME} FOR {identifier}")});
            if (!purgeConfirmation || !purgeConfirmation.required || purgeConfirmation.hidden)
              throw new Error('purge did not require a separate exact confirmation');
            purgeConfirmation.value = `PURGE VOLUMES ${{{json.dumps(VOLUME)}}} FOR ${{{json.dumps(identifier)}}}`;
            purgeConfirmation.dispatchEvent(new Event('input', {{bubbles:true}}));
          }} else if (purgeCheckbox.checked) {{
            throw new Error('managed-volume purge was selected by default');
          }} else if (volumeCheckboxes.some(input => input.checked)) {{
            throw new Error('a managed volume was selected for deletion by default');
          }}
          const action = [...document.querySelectorAll('#plugin-page button')]
            .find(button => button.textContent.trim() === 'Remove application');
          if (!action) throw new Error('individual Remove application action did not render');
          action.click();
          let completed = false;
          let observed = null;
          for (let attempt = 0; attempt < 160; attempt++) {{
            await delay(250);
            const [inventoryResponse, appsResponse, stacksResponse, catalogResponse] = await Promise.all([
              request('/api/v1/plugins/{runtime_plugin()}/operations/list', {{method:'POST',headers:{{'content-type':'application/json'}},body:'{{}}'}}),
              request('/api/v1/plugins/apps.core/operations/list', {{method:'POST',headers:{{'content-type':'application/json'}},body:'{{}}'}}),
              request('/api/v1/plugins/apps.core/operations/list_stacks', {{method:'POST',headers:{{'content-type':'application/json'}},body:'{{}}'}}),
              request('/api/v1/plugins/apps.core/operations/list_catalog', {{method:'POST',headers:{{'content-type':'application/json'}},body:'{{}}'}}),
            ]);
            if (![inventoryResponse,appsResponse,stacksResponse,catalogResponse].every(response => response.ok)) continue;
            const inventory = await inventoryResponse.json();
            const names = String(inventory.output || '').split('\\n').filter(Boolean).map(line => {{
              try {{ const row=JSON.parse(line); return String(row.Names||row.names||row.Name||row.name||''); }}
              catch {{ return ''; }}
            }});
            const apps = await appsResponse.json();
            const stacks = await stacksResponse.json();
            const catalog = await catalogResponse.json();
            observed = {{
              workloadPresent:names.some(name => name.includes({json.dumps(identifier)})),
              appPresent:apps.some(app => app.id === {json.dumps(identifier)}),
              stackPresent:stacks.some(stack => stack.id === {json.dumps(fixture_stack(case)['id'])}),
              catalogPresent:catalog.some(entry => entry.id === {json.dumps(identifier)}),
              feedback:document.querySelector('#plugin-page .ui-alert--danger:not([hidden])')?.textContent || ''
            }};
            completed = !observed.workloadPresent && !observed.appPresent
              && !observed.stackPresent && observed.catalogPresent;
            if (completed) break;
            if (observed.feedback) throw new Error(`removal UI failed: ${{observed.feedback}}`);
          }}
          if (!completed) throw new Error(`individual workload removal did not converge: ${{JSON.stringify(observed)}}`);
          return JSON.stringify({{purge:{str(purge).lower()},observed}});
        }})()"""
        return json.loads(browser.evaluate(devtools, expression, timeout=240))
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


def validate_environment() -> None:
    if GATE != "1":
        raise RuntimeError("set HOMEKHELPER_RUN_CONTAINER_REMOVAL_UI_VM_E2E=1 inside a disposable VM")
    if os.geteuid() != 0:
        raise RuntimeError("this integration must run as root inside the disposable guest")
    if RUNTIME not in {"docker", "podman"}:
        raise RuntimeError("HOMEKHELPER_UI_CONTAINER_RUNTIME must be docker or podman")
    if "@sha256:" not in IMAGE:
        raise RuntimeError("HOMEKHELPER_UI_CONTAINER_IMAGE must be pinned by digest")
    virtualization = checked(["systemd-detect-virt", "--vm"]).strip()
    if virtualization not in {"qemu", "kvm"}:
        raise RuntimeError(f"refusing container integration outside a KVM guest: {virtualization}")
    os_release = Path("/etc/os-release").read_text(encoding="utf-8")
    if 'ID=debian' not in os_release or 'VERSION_ID="13"' not in os_release:
        raise RuntimeError("container removal integration requires the disposable Debian 13 guest")
    root_metadata = MANAGED_ROOT.lstat()
    if not stat.S_ISDIR(root_metadata.st_mode):
        raise RuntimeError(f"managed container root is not a real directory: {MANAGED_ROOT}")
    checked(["systemctl", "is-active", "--quiet", "homekhelperd.service"])
    checked(["systemctl", "is-active", "--quiet", "homekhelper-privileged.service"])
    checked([RUNTIME, "info"], timeout=60)
    checked([RUNTIME, "image", "inspect", IMAGE], timeout=60)


def cleanup_fixture(api: Api, case: str) -> None:
    identifier = app_id(case)
    stack = fixture_stack(case)
    errors = []
    try:
        inventory = api.operation(runtime_plugin(), "list", {})
        output = str(inventory.get("output", "")) if isinstance(inventory, dict) else ""
        workload_present = any(
            identifier in str(row.get("Names", row.get("names", row.get("Name", ""))))
            for line in output.splitlines()
            if (row := _json_object(line)) is not None
        )
        if workload_present:
            try:
                api.operation(runtime_plugin(), "stop", {"id": identifier})
            except Exception:
                pass
            api.operation(runtime_plugin(), "remove", {"id": identifier})
    except Exception as error:
        errors.append(f"{runtime_plugin()} workload cleanup: {error}")
    try:
        api.operation("apps.core", "retire_workload", {"id": identifier})
    except Exception as error:
        errors.append(f"apps.core/retire_workload: {error}")
    try:
        catalog = api.operation("apps.core", "list_catalog", {})
        entry = next((item for item in catalog if item.get("id") == identifier), None)
        if entry is not None:
            volumes = (
                entry.get("package", {})
                .get("deployment", {})
                .get("volumes", [])
            )
            for volume in volumes:
                api.retire_catalog_volume(identifier, volume["name"])
            api.operation("apps.core", "remove_catalog", {"id": identifier})
    except Exception as error:
        errors.append(f"apps.core/remove_catalog: {error}")
    try:
        stacks = api.operation("apps.core", "list_stacks", {})
        if any(item.get("id") == stack["id"] for item in stacks):
            api.operation("apps.core", "remove_stack", {"id": stack["id"]})
    except Exception as error:
        errors.append(f"apps.core/remove_stack: {error}")
    try:
        api.operation(runtime_plugin(), "remove_network", {"id": stack["network"]})
    except Exception:
        # The application removal flow can already retire an unused single-workload network.
        pass
    if errors:
        raise RuntimeError("fixture cleanup failed: " + "; ".join(errors))


def _json_object(line: str) -> dict | None:
    try:
        value = json.loads(line)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def run() -> None:
    validate_environment()
    api = Api()
    observations = []
    try:
        # Fail before creating app/catalog fixtures when the selected runtime plugin is disabled.
        api.operation(runtime_plugin(), "list", {})
        for case, purge in CASES:
            fixture_owned = False
            try:
                assert_fixture_absent(api, case)
                fixture_owned = True
                markers = create_fixture(api, case)
                result = click_remove_from_ui(case, purge)
                if purge:
                    selected_marker = markers["selected"]
                    selected_volume = selected_marker.parent
                    if selected_volume.exists() or selected_volume.is_symlink():
                        raise RuntimeError(
                            f"purge left selected managed volume behind: {selected_volume}"
                        )
                    sibling_marker = markers["sibling"]
                    if (
                        sibling_marker.parent.is_symlink()
                        or not sibling_marker.parent.is_dir()
                        or sibling_marker.is_symlink()
                        or not sibling_marker.is_file()
                        or sibling_marker.read_text(encoding="utf-8")
                        != f"Retained sibling {case} {TOKEN}\n"
                    ):
                        raise RuntimeError(
                            f"purge changed the unselected sibling volume: {sibling_marker}"
                        )
                else:
                    expected_markers = {
                        "selected": f"HomeKhelper {case} {TOKEN}\n",
                        "sibling": f"Retained sibling {case} {TOKEN}\n",
                    }
                    for name, marker in markers.items():
                        if (
                            marker.parent.is_symlink()
                            or not marker.parent.is_dir()
                            or marker.is_symlink()
                            or not marker.is_file()
                            or marker.read_text(encoding="utf-8") != expected_markers[name]
                        ):
                            raise RuntimeError(
                                f"default removal did not retain exact managed data: {marker}"
                            )
                observations.append(result)
                print(f"individual {case} removal passed for {app_id(case)}")
            finally:
                if fixture_owned:
                    cleanup_fixture(api, case)
    finally:
        api.logout()
    print(json.dumps({"runtime": RUNTIME, "cases": observations}, indent=2))


if __name__ == "__main__":
    run()
