#!/usr/bin/env python3
"""Exercise real LUKS recovery-key actions through the installed browser UI.

Run as root inside the disposable Debian guest. The only block device modified is a loop device
backed by a new sparse image created below /var/tmp; existing guest and host disks are untouched.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit

import ui_browser_vm_e2e as browser


BASE_URL = os.environ.get("HOMEKHELPER_UI_BASE_URL", "http://127.0.0.1:9080")
USERNAME = os.environ.get("HOMEKHELPER_UI_USERNAME", "integration-admin")
EXPECTED_DAEMON_SHA256 = os.environ.get("HOMEKHELPER_EXPECTED_DAEMON_SHA256", "").strip().lower()
PACKAGE_DAEMON = Path("/usr/bin/homekhelperd")
DROPIN_DIR = Path("/run/systemd/system/homekhelperd.service.d")
DROPIN_PATH = DROPIN_DIR / "99-luks-browser-e2e.conf"


def run(arguments: list[str], *, input_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        arguments,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )


def secret_put(name: str, value: bytes) -> None:
    run(
        [
            "runuser", "-u", "homekhelper", "--", "/usr/bin/homectl", "secret", "put",
            "storage.luks", name, "--state-path", "/var/lib/homekhelper/homekhelper.db",
        ],
        input_bytes=value,
    )


def secret_delete(name: str) -> None:
    subprocess.run(
        [
            "runuser", "-u", "homekhelper", "--", "/usr/bin/homectl", "secret", "delete",
            "storage.luks", name, "--state-path", "/var/lib/homekhelper/homekhelper.db",
            "--i-understand-this-deletes-the-secret",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )


def verify_key(device: str, key_path: Path, *, accepted: bool) -> None:
    result = subprocess.run(
        ["/usr/sbin/cryptsetup", "open", "--test-passphrase", "--key-file", str(key_path), device],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if (result.returncode == 0) != accepted:
        expectation = "accepted" if accepted else "rejected"
        raise RuntimeError(f"cryptsetup did not {expectation} the expected recovery credential")


def wait_for_health(timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    last_error = "no response"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{BASE_URL}/api/v1/health", timeout=1) as response:
                payload = json.loads(response.read())
            if response.status == 200 and payload.get("status") == "ok":
                return
            last_error = f"unexpected health response: {payload!r}"
        except Exception as error:  # service restart has a short expected outage
            last_error = str(error)
        time.sleep(0.25)
    raise RuntimeError(f"homekhelperd did not become healthy: {last_error}")


def systemd_value(property_name: str) -> str:
    return run(
        ["/usr/bin/systemctl", "show", "homekhelperd.service", f"--property={property_name}", "--value"]
    ).stdout.decode().strip()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_daemon_head() -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", EXPECTED_DAEMON_SHA256):
        raise RuntimeError(
            "HOMEKHELPER_EXPECTED_DAEMON_SHA256 must contain the candidate daemon SHA-256"
        )
    pid_text = systemd_value("MainPID")
    try:
        pid = int(pid_text)
    except ValueError as error:
        raise RuntimeError("systemd did not report a valid homekhelperd MainPID") from error
    if pid <= 1:
        raise RuntimeError("homekhelperd has no live MainPID")

    if not PACKAGE_DAEMON.is_file():
        raise RuntimeError("the candidate package daemon binary is missing")
    package_hash = sha256_file(PACKAGE_DAEMON)
    process_hash = sha256_file(Path("/proc") / str(pid) / "exe")
    if package_hash != EXPECTED_DAEMON_SHA256 or process_hash != EXPECTED_DAEMON_SHA256:
        raise RuntimeError(
            "active daemon SHA-256 does not match the expected verified candidate "
            f"(expected={EXPECTED_DAEMON_SHA256}, package={package_hash}, running={process_hash})"
        )


def install_test_dropin(loop: str, state: dict[str, bool]) -> None:
    """Expose only the test loop node to the service while preserving its sandbox."""
    if DROPIN_PATH.exists():
        raise RuntimeError(f"refusing to overwrite existing temporary systemd drop-in: {DROPIN_PATH}")
    if subprocess.run(
        ["/usr/bin/systemctl", "is-active", "--quiet", "homekhelperd.service"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode != 0:
        raise RuntimeError("refusing LUKS E2E: homekhelperd.service is not active before the test")
    if systemd_value("PrivateDevices") != "yes" or systemd_value("DevicePolicy") != "closed":
        raise RuntimeError("refusing LUKS E2E: homekhelperd is not using its expected device sandbox")
    node = Path(loop)
    node_stat = node.stat()
    if not stat.S_ISBLK(node_stat.st_mode) or os.major(node_stat.st_rdev) != 7:
        raise RuntimeError("refusing LUKS E2E: test path is not a loop block device")
    state["directory_created"] = not DROPIN_DIR.exists()
    DROPIN_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    contents = (
        "[Service]\n"
        "Environment=HOMEKHELPER_STORAGE_LUKS_RUNTIME=true\n"
        f"BindPaths={node}\n"
        f"DeviceAllow={node} rw\n"
    )
    descriptor = os.open(DROPIN_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    state["owned"] = True
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        DROPIN_PATH.unlink(missing_ok=True)
        raise
    run(["/usr/bin/systemctl", "daemon-reload"])
    run(["/usr/bin/systemctl", "restart", "homekhelperd.service"])
    wait_for_health()
    verify_daemon_head()


def restore_service(created_directory: bool) -> bool:
    """Remove the temporary device grant and restart the unmodified service."""
    DROPIN_PATH.unlink(missing_ok=True)
    if created_directory:
        try:
            DROPIN_DIR.rmdir()
        except FileNotFoundError:
            pass
    run(["/usr/bin/systemctl", "daemon-reload"])
    run(["/usr/bin/systemctl", "restart", "homekhelperd.service"])
    wait_for_health()
    return True


def browser_flow(device_name: str, references: dict[str, str], password: str) -> dict[str, object]:
    profile = browser.create_ui_temporary_directory("browser")
    reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    reservation.bind(("127.0.0.1", 0))
    port = reservation.getsockname()[1]
    reservation.close()
    process, stderr_path = browser.start_chromium(profile, port, BASE_URL)
    devtools = None
    try:
        devtools = browser.connect_browser(process, port, BASE_URL, stderr_path, "LUKS browser E2E")
        devtools.command("Page.enable")
        devtools.command("Runtime.enable")
        browser.navigate_browser(devtools, process, stderr_path, BASE_URL)
        window_result = devtools.command("Runtime.evaluate", expression="window", returnByValue=False)
        window_object_id = window_result.get("result", {}).get("objectId")
        if not isinstance(window_object_id, str):
            raise RuntimeError("could not initialize the private browser test context")
        devtools.command(
            "Runtime.callFunctionOn",
            objectId=window_object_id,
            functionDeclaration="function(value) { this.__luksRecoveryTestPassword = value; }",
            arguments=[{"value": password}],
            returnByValue=True,
        )
        script = f"""(async () => {{
          const waitFor = async (predicate, label, timeout = 12000) => {{
            const until = Date.now() + timeout;
            while (Date.now() < until) {{ if (predicate()) return; await new Promise(r => setTimeout(r, 50)); }}
            throw new Error(`${{label}} did not appear`);
          }};
          await waitFor(() => document.querySelector('#login-dialog')?.open, 'login dialog');
          const loginForm = document.querySelector('#login-form');
          if (!loginForm) throw new Error('login form is missing');
          loginForm.elements.username.value = {json.dumps(USERNAME)};
          loginForm.elements.password.value = window.__luksRecoveryTestPassword;
          loginForm.requestSubmit();
          await waitFor(() => !document.querySelector('#login-dialog')?.open, 'admin login');
          const session = await fetch('/api/v1/auth/session').then(response => response.json());
          if (!session.csrf_token) throw new Error('login did not issue a CSRF token');
          if (!session.subject?.roles?.includes('administrator')) {{
            throw new Error(`LUKS UI E2E account is not an administrator; session roles=${{JSON.stringify(session.subject?.roles || [])}}`);
          }}
          const home = [...document.querySelectorAll('#nav button')].find(button => button.getAttribute('aria-label') === 'Home');
          if (!home) throw new Error('Home navigation button is missing');
          home.click();
          const contributions = await fetch('/api/v1/ui/contributions').then(response => response.json());
          const entry = contributions.find(([plugin, item]) => plugin === 'storage.luks' && (item.type === 'page' || item.type === 'workspace_page'));
          if (!entry) throw new Error('storage.luks is not installed or has no workspace contribution');
          const category = [...document.querySelectorAll('#plugin-tools [role=tab]')].find(tab => tab.textContent.includes('Storage'));
          category?.click();
          await waitFor(() => [...document.querySelectorAll('#plugin-tools .plugin-tool-card h3')].some(h => h.textContent.trim() === entry[1].title), 'LUKS workspace card');
          const card = [...document.querySelectorAll('#plugin-tools .plugin-tool-card')].find(item => item.querySelector('h3')?.textContent.trim() === entry[1].title);
          [...card.querySelectorAll('button')].find(button => button.textContent.trim() === 'Open tool')?.click();
          await waitFor(() => document.querySelector('#plugin-page .luks-recovery-form'), 'LUKS recovery form');
          const form = document.querySelector('#plugin-page .luks-recovery-form');
          const device = form.elements.device;
          const visibleDevices = [...device.options].map(option => option.value).filter(Boolean);
          if (visibleDevices.length !== 1 || visibleDevices[0] !== {json.dumps(device_name)})
            throw new Error(`service device sandbox exposed unexpected storage devices: ${{visibleDevices.join(',')}}`);
          const flow = form.elements.flow;
          const calls = [];
          const operationCalls = [];
          const diagnostics = {{network:[], errors:[], openedDialogs:[]}};
          const ids = {json.dumps(references)};
          const sensitiveValues = [window.__luksRecoveryTestPassword, ...Object.values(ids)];
          const redact = value => {{
            let safe = String(value ?? '');
            for (const sensitive of sensitiveValues) {{
              if (sensitive) safe = safe.split(sensitive).join('[redacted]');
            }}
            return safe.slice(0, 400);
          }};
          const safeFailureText = selector => [...document.querySelectorAll(selector)]
            .filter(node => !node.hidden && node.getAttribute('aria-hidden') !== 'true')
            .map(node => redact(node.textContent.trim()))
            .filter(Boolean);
          const onWindowError = event => diagnostics.errors.push({{kind:'error',message:redact(event.message)}});
          const onUnhandledRejection = event => diagnostics.errors.push({{kind:'unhandledrejection',message:redact(event.reason?.message || event.reason)}});
          window.addEventListener('error', onWindowError);
          window.addEventListener('unhandledrejection', onUnhandledRejection);
          const originalShowModal = HTMLDialogElement.prototype.showModal;
          HTMLDialogElement.prototype.showModal = function(...args) {{
            diagnostics.openedDialogs.push(this.id || 'unnamed-dialog');
            return originalShowModal.apply(this, args);
          }};
          const originalFetch = window.fetch.bind(window);
          window.fetch = async (input, init = {{}}) => {{
            const url = new URL(typeof input === 'string' ? input : input.url, location.href);
            const method = String(init.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();
            const relevant = url.pathname.startsWith('/api/v1/auth/host-access-token') ||
              url.pathname.startsWith('/api/v1/plugins/storage.core/operations/') ||
              url.pathname.startsWith('/api/v1/plugins/storage.luks/operations/');
            const headers = new Headers(init.headers || (input instanceof Request ? input.headers : undefined));
            if (method === 'POST' && url.pathname.startsWith('/api/v1/plugins/storage.luks/operations/')) {{
              let keys = [];
              try {{ keys = Object.keys(JSON.parse(init.body || '{{}}')).sort(); }} catch {{}}
              operationCalls.push({{operation:url.pathname.split('/').at(-1), keys, csrf:Boolean(headers.get('x-csrf-token')), elevated:Boolean(headers.get('x-homekhelper-host-access-token'))}});
            }}
            try {{
              const response = await originalFetch(input, init);
              if (relevant) {{
                let message = '';
                if (!response.ok) {{
                  const body = await response.clone().text();
                  try {{ message = JSON.parse(body).error || ''; }} catch {{ message = body; }}
                }}
                diagnostics.network.push({{path:url.pathname,method,status:response.status,error:message ? redact(message) : ''}});
              }}
              return response;
            }} catch (error) {{
              if (relevant) diagnostics.network.push({{path:url.pathname,method,networkError:redact(error?.message || error)}});
              throw error;
            }}
          }};
          window.confirm = message => {{ calls.push({{confirmation:message}}); return true; }};
          const collectFailureDiagnostics = (phase, operation) => {{
            const invalidFields = [...form.elements]
              .filter(element => element.willValidate && !element.validity.valid)
              .map(element => ({{
                name:element.name || element.id || element.tagName.toLowerCase(),
                valueMissing:element.validity.valueMissing,
                typeMismatch:element.validity.typeMismatch,
                patternMismatch:element.validity.patternMismatch,
                tooLong:element.validity.tooLong,
                message:redact(element.validationMessage)
              }}));
            const roles = typeof currentSubject === 'undefined' ? null : (currentSubject?.roles || null);
            return {{
              phase,
              operation,
              administratorRoles:roles,
              accountRoleLabel:redact(document.querySelector('#account-detail')?.textContent || ''),
              elevationTokenPresent:Boolean(sessionStorage.getItem('homekhelper.host-access-token')),
              elevationDialogOpen:Boolean(document.querySelector('#host-access-dialog')?.open),
              hostAccessError:safeFailureText('#host-access-error'),
              formAlerts:safeFailureText('.luks-recovery-form [role="alert"], .luks-recovery-form .ui-alert--danger'),
              toast:safeFailureText('#toast'),
              invalidFields,
              submitDisabled:form.querySelector('[type="submit"]')?.disabled ?? null,
              operationCalls,
              selectedDeviceIsFixture:device.value === {json.dumps(device_name)},
              openedDialogs:diagnostics.openedDialogs,
              network:diagnostics.network,
              browserErrors:diagnostics.errors
            }};
          }};
          const waitForState = async (predicate, operation, phase, timeout = 12000) => {{
            const until = Date.now() + timeout;
            while (Date.now() < until) {{
              if (predicate()) return;
              const state = collectFailureDiagnostics(phase, operation);
              if (state.hostAccessError.length || state.formAlerts.length || state.browserErrors.length) {{
                throw new Error(`${{operation}} ${{phase}} was rejected before the expected state; diagnostics=${{JSON.stringify(state)}}`);
              }}
              await new Promise(resolve => setTimeout(resolve, 50));
            }}
            throw new Error(`${{operation}} ${{phase}} did not complete; diagnostics=${{JSON.stringify(collectFailureDiagnostics(phase, operation))}}`);
          }};
          const perform = async (operation, fields, confirmation) => {{
            flow.value = operation; flow.dispatchEvent(new Event('change', {{bubbles:true}}));
            device.value = {json.dumps(device_name)}; device.dispatchEvent(new Event('change', {{bubbles:true}}));
            await new Promise(r => setTimeout(r, 20));
            for (const [name, value] of Object.entries(fields)) form.elements[name].value = value;
            form.elements.confirmation.value = confirmation();
            sessionStorage.removeItem('homekhelper.host-access-token');
            sessionStorage.removeItem('homekhelper.host-access-expiry');
            const previousSuccess = [...form.querySelectorAll('.ui-alert--success')]
              .map(node => node.textContent.trim());
            form.requestSubmit();
            await waitForState(
              () => Boolean(document.querySelector('#host-access-dialog')?.open),
              operation,
              'administrator prompt',
            );
            const elevation = document.querySelector('#host-access-form');
            if (!elevation) throw new Error('administrator elevation form is unavailable');
            elevation.elements.password.value = window.__luksRecoveryTestPassword;
            elevation.elements.acknowledged.checked = true;
            elevation.requestSubmit();
            await waitForState(
              () => !document.querySelector('#host-access-dialog')?.open,
              operation,
              'administrator elevation completion',
            );
            await waitForState(
              () => [...form.querySelectorAll('.ui-alert--success')].some(node =>
                node.textContent.includes('completed') && !previousSuccess.includes(node.textContent.trim())),
              operation,
              'LUKS operation success',
              180000,
            );
            form.elements.flow.value = operation;
          }};
          const confirmation = operation => `${{operation}} LUKS RECOVERY KEY /dev/${{device.value}}`;
          await perform('enroll_recovery_key', {{current_secret_key:ids.current,recovery_secret_key:ids.first}}, () => confirmation('ENROLL'));
          await perform('rotate_recovery_key', {{current_secret_key:ids.current,old_recovery_secret_key:ids.first,new_recovery_secret_key:ids.second}}, () => confirmation('ROTATE'));
          await perform('remove_recovery_key', {{current_secret_key:ids.current,recovery_secret_key:ids.second}}, () => confirmation('REMOVE'));
          window.fetch = originalFetch;
          HTMLDialogElement.prototype.showModal = originalShowModal;
          window.removeEventListener('error', onWindowError);
          window.removeEventListener('unhandledrejection', onUnhandledRejection);
          return JSON.stringify({{login:200,device:{json.dumps(device_name)},confirmations:calls.map(item => item.confirmation),operations:operationCalls,network:diagnostics.network,openedDialogs:diagnostics.openedDialogs}});
        }})()"""
        return json.loads(browser.evaluate(devtools, script, timeout=600))
    finally:
        if devtools is not None:
            try:
                window_result = devtools.command("Runtime.evaluate", expression="window", returnByValue=False)
                window_object_id = window_result.get("result", {}).get("objectId")
                if isinstance(window_object_id, str):
                    devtools.command(
                        "Runtime.callFunctionOn",
                        objectId=window_object_id,
                        functionDeclaration="function() { delete this.__luksRecoveryTestPassword; }",
                        returnByValue=True,
                    )
            except Exception:
                pass
        browser.cleanup_chromium_session(
            devtools,
            process,
            [(profile, "browser")],
            primary_error_active=sys.exc_info()[0] is not None,
        )


def main() -> None:
    if os.geteuid() != 0:
        raise SystemExit("run this scenario as root inside the disposable Debian VM")
    virtualization = subprocess.run(
        ["systemd-detect-virt", "--vm"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    if virtualization.returncode != 0 or virtualization.stdout.strip() not in {"qemu", "kvm"}:
        raise SystemExit("refusing to create a loop device outside the disposable QEMU/KVM guest")
    origin = urlsplit(BASE_URL)
    if origin.scheme not in {"http", "https"} or origin.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("HOMEKHELPER_UI_BASE_URL must use a loopback HTTP(S) origin")
    password = os.environ.get("HOMEKHELPER_UI_PASSWORD")
    if not password:
        raise SystemExit("HOMEKHELPER_UI_PASSWORD is required")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", EXPECTED_DAEMON_SHA256):
        raise SystemExit("HOMEKHELPER_EXPECTED_DAEMON_SHA256 must contain the verified candidate daemon SHA-256")
    verify_daemon_head()
    if DROPIN_PATH.exists():
        raise SystemExit(f"refusing LUKS E2E: temporary drop-in already exists at {DROPIN_PATH}")
    for required in ("/usr/sbin/cryptsetup", "/usr/sbin/losetup", "/usr/bin/homectl", "/usr/bin/chromium"):
        if not Path(required).is_file():
            raise SystemExit(f"required Debian test package is missing: {required}")

    root = Path(tempfile.mkdtemp(prefix="homekhelper-luks-recovery-browser-", dir="/var/tmp"))
    os.chmod(root, 0o700)
    image = root / "test-volume.img"
    current_file = root / "current.key"
    old_recovery_file = root / "old-recovery.key"
    new_recovery_file = root / "new-recovery.key"
    loop = ""
    dropin_state = {"owned": False, "directory_created": False}
    service_restored = False
    stored_names: list[str] = []
    names = {name: f"browser-e2e-{secrets.token_hex(8)}-{name}" for name in ("current", "first", "second")}
    # SecretStore LUKS values deliberately reject NUL bytes before passing them to cryptsetup.
    # URL-safe random tokens preserve high entropy while keeping this fixture within that API.
    current = secrets.token_urlsafe(32).encode("ascii")
    first = secrets.token_urlsafe(32).encode("ascii")
    second = secrets.token_urlsafe(32).encode("ascii")
    try:
        for path, value in ((current_file, current), (old_recovery_file, first), (new_recovery_file, second)):
            path.write_bytes(value)
            os.chmod(path, 0o600)
        with image.open("xb") as stream:
            stream.truncate(256 * 1024 * 1024)
        loop = run(["/usr/sbin/losetup", "--find", "--show", str(image)]).stdout.decode().strip()
        if not loop.startswith("/dev/loop") or not loop[9:].isdigit():
            raise RuntimeError("losetup returned an unexpected test-device path")
        backing_file = run(
            ["/usr/sbin/losetup", "--noheadings", "--output", "BACK-FILE", loop]
        ).stdout.decode().strip()
        if Path(backing_file).resolve(strict=True) != image.resolve(strict=True):
            raise RuntimeError("created loop device is not backed by the new test image")
        run(["/usr/sbin/cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode", "--key-file", str(current_file), loop])
        run(["/usr/sbin/cryptsetup", "luksAddKey", "--key-file", str(current_file), "--new-keyfile", str(old_recovery_file), loop])
        for name, value in ((names["current"], current), (names["first"], first), (names["second"], second)):
            secret_put(name, value)
            stored_names.append(name)

        install_test_dropin(loop, dropin_state)

        result = browser_flow(
            Path(loop).name,
            names,
            password,
        )
        if result.get("login") != 200 or result.get("device") != Path(loop).name:
            raise RuntimeError(f"LUKS browser workflow returned unexpected metadata: {result}")
        expected_confirmations = [
            f"Add a recovery key for {Path(loop).name}? HomeKhelper will resolve the selected SecretStore references and update LUKS keyslots.",
            f"Replace a recovery key for {Path(loop).name}? HomeKhelper will resolve the selected SecretStore references and update LUKS keyslots.",
            f"Remove a recovery key for {Path(loop).name}? HomeKhelper will resolve the selected SecretStore references and update LUKS keyslots.",
        ]
        expected_operation_keys = [
            ["confirmation", "current_secret_key", "device", "device_identity", "recovery_secret_key"],
            ["confirmation", "current_secret_key", "device", "device_identity", "new_recovery_secret_key", "old_recovery_secret_key"],
            ["confirmation", "current_secret_key", "device", "device_identity", "recovery_secret_key"],
        ]
        operations = result.get("operations")
        if (
            result.get("confirmations") != expected_confirmations
            or not isinstance(operations, list)
            or len(operations) != 3
            or [sorted(operation.get("keys", [])) for operation in operations] != expected_operation_keys
            or [operation.get("operation") for operation in operations]
            != ["enroll_recovery_key", "rotate_recovery_key", "remove_recovery_key"]
            or not all(operation.get("csrf") and operation.get("elevated") for operation in operations)
        ):
            raise RuntimeError(f"LUKS browser confirmation flow returned unexpected results: {result}")
        verify_key(loop, current_file, accepted=True)
        verify_key(loop, old_recovery_file, accepted=False)
        verify_key(loop, new_recovery_file, accepted=False)
        print("PASS: real browser enrollment, recovery-key replacement and removal succeeded on a VM-local loop image")
    finally:
        cleanup_errors = []
        for name in stored_names:
            try:
                secret_delete(name)
            except Exception:
                cleanup_errors.append(f"failed to remove temporary SecretStore entry {name}")
        if dropin_state["owned"]:
            try:
                service_restored = restore_service(dropin_state["directory_created"])
                try:
                    verify_daemon_head()
                except Exception as error:
                    cleanup_errors.append(f"restored daemon does not match the expected candidate: {error}")
            except Exception as error:
                cleanup_errors.append(f"failed to restore homekhelperd after temporary device access: {error}")
                stopped = subprocess.run(
                    ["/usr/bin/systemctl", "stop", "homekhelperd.service"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
                if stopped.returncode == 0:
                    service_restored = True
        else:
            service_restored = True
        if loop:
            if service_restored:
                detached = subprocess.run(["/usr/sbin/losetup", "--detach", loop], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                if detached.returncode != 0:
                    cleanup_errors.append("failed to detach the test loop device")
            else:
                cleanup_errors.append("kept the loop image attached because the service could not be restored or stopped")
        for path in (current_file, old_recovery_file, new_recovery_file):
            try:
                if path.exists():
                    path.write_bytes(b"\0" * path.stat().st_size)
                    path.unlink()
            except OSError:
                cleanup_errors.append(f"failed to remove temporary key file {path.name}")
        if service_restored:
            try:
                shutil.rmtree(root)
            except OSError:
                cleanup_errors.append("failed to remove the temporary LUKS image directory")
        else:
            cleanup_errors.append(f"preserved temporary image for safe recovery at {root}")
        if dropin_state["owned"] and service_restored:
            try:
                wait_for_health()
            except Exception as error:
                cleanup_errors.append(f"restored service healthcheck failed: {error}")
        if cleanup_errors:
            if sys.exc_info()[0] is not None:
                print("LUKS E2E cleanup errors: " + "; ".join(cleanup_errors), file=sys.stderr)
            else:
                raise RuntimeError("LUKS E2E cleanup failed: " + "; ".join(cleanup_errors))


if __name__ == "__main__":
    main()
