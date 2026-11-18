#!/usr/bin/env python3
"""Exercise an app storage-root migration through the real browser and daemon API.

This script is intended to run only inside a disposable Debian QCOW2 guest. It creates two
guest-local sparse image files and formats only their verified loop devices as Btrfs.
"""

from __future__ import annotations

import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ui_browser_vm_e2e as browser  # noqa: E402


BASE_URL = os.environ.get("HOMEKHELPER_UI_BASE_URL", "http://127.0.0.1:9080")
USERNAME = os.environ.get("HOMEKHELPER_UI_USERNAME", "integration-admin")
PASSWORD = os.environ["HOMEKHELPER_UI_PASSWORD"]
IMAGE_TAG = os.environ.get("HOMEKHELPER_UI_MIGRATION_IMAGE", "nginx:1.27.3-alpine")
GATE = os.environ.get("HOMEKHELPER_RUN_STORAGE_MIGRATION_UI_VM_E2E")
TOKEN = secrets.token_hex(6)
APP_ID = f"storage-ui-{TOKEN}"
APP_NAME = f"Storage migration UI {TOKEN}"
SOURCE_ROOT_ID = f"ui-src-{TOKEN}"
TARGET_ROOT_ID = f"ui-dst-{TOKEN}"
VOLUME_NAME = "migration-data"
CONTAINER_PATH = "/migration-data"
TEST_MARKER = b"HomeKhelper browser storage migration fixture\n"
TEST_STAGE = Path(f"/var/tmp/homekhelper-storage-ui-{TOKEN}")


def checked(arguments: list[str], *, text: bool = True) -> str | bytes:
    return subprocess.run(
        arguments,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        timeout=180,
    ).stdout


class Api:
    def __init__(self, base_url: str, username: str, password: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.cookies = http.cookiejar.CookieJar()
        self.client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookies))
        response = self.request("POST", "/api/v1/auth/login", {"username": username, "password": password})
        self.csrf = response.get("csrf_token")
        if not isinstance(self.csrf, str) or not self.csrf:
            raise RuntimeError("migration browser test could not establish a CSRF-bound session")
        elevation = self.request(
            "POST", "/api/v1/auth/host-access-token/challenge", {"password": password}
        )
        self.elevation = elevation.get("token")
        if not isinstance(self.elevation, str) or not self.elevation:
            raise RuntimeError("migration browser test could not elevate the administrator session")

    def request(
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        *,
        csrf: bool = True,
    ) -> dict | list:
        headers = {"content-type": "application/json"}
        if csrf and hasattr(self, "csrf"):
            headers["x-csrf-token"] = self.csrf
        if hasattr(self, "elevation"):
            headers["x-homekhelper-host-access-token"] = self.elevation
        body = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
        request = urllib.request.Request(
            f"{self.base_url}{path}", data=body, headers=headers, method=method
        )
        try:
            with self.client.open(request, timeout=30) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", "replace")
            raise RuntimeError(f"{method} {path} returned HTTP {error.code}: {detail}") from error
        if not raw:
            return {}
        return json.loads(raw)

    def operation(self, plugin: str, operation: str, payload: dict) -> dict | list:
        return self.request(
            "POST",
            f"/api/v1/plugins/{plugin}/operations/{operation}",
            payload,
        )


def safe_loop(image: Path) -> str:
    image.touch(mode=0o600, exist_ok=False)
    with image.open("r+b") as file:
        file.truncate(256 * 1024 * 1024)
    device = str(checked(["losetup", "--find", "--show", str(image)]).strip())
    back_file = str(
        checked(["losetup", "--list", "--noheadings", "--output", "BACK-FILE", device]).strip()
    )
    if Path(back_file).resolve() != image.resolve():
        checked(["losetup", "--detach", device])
        raise RuntimeError(f"loop device {device} does not point to the guest test image")
    return device


def make_btrfs_root(image: Path, mount_id: str, api: Api) -> tuple[str, Path]:
    device = safe_loop(image)
    expected_mount = Path("/mnt/homekhelper/storage") / mount_id
    try:
        checked(["mkfs.btrfs", "--force", "--quiet", device])
        filesystem_uuid = str(checked(["blkid", "--output", "value", "--match-tag", "UUID", device])).strip()
        checked(["udevadm", "trigger", "--action=change", "--subsystem-match=block", "--sysname-match", Path(device).name])
        checked(["udevadm", "settle", "--timeout=10"])
        response = api.operation("storage.mount", "mount", {
            "id": mount_id,
            "filesystem_uuid": filesystem_uuid,
            "filesystem": "btrfs",
        })
        mount_path = Path(response["mount_path"])
        if mount_path != expected_mount or response.get("mounted") is not True:
            raise RuntimeError("storage provider returned an unexpected test mount")
        if checked([
            "findmnt", "--first-only", "--mountpoint", str(mount_path),
            "--noheadings", "--output", "FSTYPE",
        ]).strip() != "btrfs":
            raise RuntimeError(f"test mount {mount_path} is not Btrfs")
        return device, mount_path
    except Exception as error:
        # A failed helper request must not strand the disposable loop device. If the API did
        # finish mounting before validation failed, ask the same typed provider to unmount it.
        # Never detach a loop device that still has a live mount.
        if os.path.ismount(expected_mount):
            try:
                api.operation("storage.mount", "unmount", {"id": mount_id})
                expected_mount.rmdir()
            except Exception as cleanup_error:
                raise RuntimeError(
                    f"{error}; failed to roll back temporary storage mount: {cleanup_error}"
                ) from error
        if not os.path.ismount(expected_mount):
            checked(["losetup", "--detach", device])
        raise


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def runtime_row(api: Api) -> dict:
    result = api.operation("containers.docker", "list", {})
    output = result.get("output", "") if isinstance(result, dict) else ""
    for line in output.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if APP_ID in str(row.get("Names", row.get("names", row.get("Name", "")))):
            return row
    raise RuntimeError("Docker inventory no longer contains the migrated app")


def browser_migration(api: Api, source_path: Path, target_path: Path, original_id: str) -> dict:
    profile = Path(f"/tmp/homekhelper-storage-ui-browser-{TOKEN}")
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
            "storage migration Chromium DevTools endpoint did not start",
        )
        devtools.command("Page.enable")
        browser.navigate_browser(devtools, process, browser_stderr, BASE_URL)
        login = json.loads(
            browser.evaluate(
                devtools,
                f"""(async () => {{
                  const response = await fetch('/api/v1/auth/login', {{
                    method: 'POST', headers: {{'content-type':'application/json'}},
                    body: JSON.stringify({{username:{json.dumps(USERNAME)},password:{json.dumps(PASSWORD)}}})
                  }});
                  return JSON.stringify({{status:response.status, session:await response.json()}});
                }})()""",
            )
        )
        if login["status"] != 200 or not login["session"].get("csrf_token"):
            raise RuntimeError("browser failed to establish the migration session")
        browser.evaluate(
            devtools,
            f"sessionStorage.setItem('homekhelper.csrf', {json.dumps(login['session']['csrf_token'])})",
        )
        browser.navigate_browser(devtools, process, browser_stderr, BASE_URL)
        expression = f"""(async () => {{
          const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
          const csrf = sessionStorage.getItem('homekhelper.csrf');
          const request = (url, options = {{}}) => fetch(url, {{
            ...options, credentials:'same-origin',
            headers:{{'x-csrf-token':csrf,...(options.headers || {{}})}}
          }});
          const confirmations = [];
          const priorConfirm = window.confirm;
          window.confirm = message => {{ confirmations.push(String(message)); return true; }};
          const navigation = [...document.querySelectorAll('#nav button')]
            .find(button => button.getAttribute('aria-label') === 'Apps');
          if (!navigation) throw new Error('Apps workspace navigation is unavailable');
          navigation.click();
          await delay(300);
          let card = null;
          for (let attempt = 0; attempt < 40; attempt++) {{
            card = [...document.querySelectorAll('#plugin-page .app-manager-card')]
              .find(item => item.textContent.includes({json.dumps(APP_NAME)}) &&
                [...item.querySelectorAll('button')]
                  .some(button => button.textContent.trim() === 'Edit definition'));
            if (card) break;
            await delay(100);
          }}
          if (!card) throw new Error('migrating catalog definition is not visible in Apps');
          const edit = [...card.querySelectorAll('button')]
            .find(button => button.textContent.trim() === 'Edit definition');
          if (!edit || edit.disabled) throw new Error('installed app definition cannot be edited');
          edit.click();
          await delay(150);
          const form = document.querySelector('#plugin-page form.manager-form');
          const row = form?.querySelector('[data-deployment-list="volumes"] .deployment-row');
          const rootField = row?.querySelector('[data-deployment-field="storage_root"]');
          if (!form || !rootField) throw new Error('managed storage root editor did not render');
          rootField.value = {json.dumps(TARGET_ROOT_ID)};
          rootField.dispatchEvent(new Event('input', {{bubbles:true}}));
          rootField.dispatchEvent(new Event('change', {{bubbles:true}}));
          const planned = JSON.parse(form.elements.deployment.value);
          if (planned.volumes?.[0]?.storage_root !== {json.dumps(TARGET_ROOT_ID)})
            throw new Error('guided storage-root editor did not update the deployment plan');
          form.requestSubmit();
          let observation = null;
          for (let attempt = 0; attempt < 400; attempt++) {{
            await delay(250);
            const elevationDialog = document.querySelector('#host-access-dialog');
            if (elevationDialog?.open && !elevationDialog.dataset.e2eSubmitted) {{
              elevationDialog.dataset.e2eSubmitted = 'true';
              const elevationForm = document.querySelector('#host-access-form');
              elevationForm.elements.password.value = {json.dumps(PASSWORD)};
              elevationForm.elements.acknowledged.checked = true;
              elevationForm.requestSubmit();
              await delay(500);
              if (elevationDialog.open) {{
                const detail = document.querySelector('#host-access-error')?.textContent || '';
                throw new Error(`administrator step-up did not complete: ${{detail}}`);
              }}
            }}
            const [catalogResponse, runtimeResponse] = await Promise.all([
              request('/api/v1/plugins/apps.core/operations/list_catalog', {{
                method:'POST', headers:{{'content-type':'application/json'}}, body:'{{}}'
              }}),
              request('/api/v1/plugins/containers.docker/operations/list', {{
                method:'POST', headers:{{'content-type':'application/json'}}, body:'{{}}'
              }}),
            ]);
            if (!catalogResponse.ok || !runtimeResponse.ok) continue;
            const entries = await catalogResponse.json();
            const entry = entries.find(item => item.id === {json.dumps(APP_ID)});
            const output = String((await runtimeResponse.json()).output || '');
            const rows = output.split('\\n').filter(Boolean).map(line => {{
              try {{ return JSON.parse(line); }} catch {{ return null; }}
            }}).filter(Boolean);
            const workload = rows.find(item => String(
              item.Names || item.names || item.Name || item.name || ''
            ).includes({json.dumps(APP_ID)}));
            const workloadId = String(workload?.ID || workload?.Id || workload?.id || '');
            const state = String(workload?.State || workload?.state || '').trim();
            const mounts = JSON.stringify(workload?.Mounts ?? workload?.mounts ?? '');
            observation = {{
              catalogRoot:entry?.package?.deployment?.volumes?.[0]?.storage_root || null,
              workloadId,
              state,
              mounts,
            }};
            const running = /^(?:up(?:\\s|$)|running(?:\\s|$))/i.test(state);
            if (observation.catalogRoot === {json.dumps(TARGET_ROOT_ID)}
              && workloadId && workloadId !== {json.dumps(original_id)} && running
              && mounts.includes({json.dumps(str(target_path))})) break;
            const failure = document.querySelector('#plugin-page form.manager-form .ui-alert--danger:not([hidden])');
            if (failure) throw new Error(`App migration UI failed: ${{failure.textContent}}`);
          }}
          window.confirm = priorConfirm;
          const message = confirmations.find(item => item.toLowerCase().includes('managed volumes will be copied')) || '';
          if (!message.includes('briefly unavailable'))
            throw new Error(`migration confirmation did not describe the interruption and copy: ${{JSON.stringify(confirmations)}}`);
          if (!observation || observation.catalogRoot !== {json.dumps(TARGET_ROOT_ID)}
            || !observation.workloadId || observation.workloadId === {json.dumps(original_id)}
            || !/^(?:up(?:\\s|$)|running(?:\\s|$))/i.test(observation.state))
            throw new Error(`browser migration did not converge: ${{JSON.stringify(observation)}}`);
          return JSON.stringify({{confirmation:message,observation}});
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


def run() -> None:
    if GATE != "1":
        raise RuntimeError("set HOMEKHELPER_RUN_STORAGE_MIGRATION_UI_VM_E2E=1 in a disposable VM")
    if os.geteuid() != 0:
        raise RuntimeError("this integration must run as root inside the disposable Debian guest")
    if TEST_STAGE.exists() or TEST_STAGE.is_symlink():
        raise RuntimeError(f"unique storage migration stage unexpectedly exists: {TEST_STAGE}")
    TEST_STAGE.mkdir(mode=0o700)
    source_mount = Path("/mnt/homekhelper/storage") / SOURCE_ROOT_ID
    target_mount = Path("/mnt/homekhelper/storage") / TARGET_ROOT_ID
    source_image = TEST_STAGE / "source-btrfs.img"
    target_image = TEST_STAGE / "target-btrfs.img"
    registry_path = Path("/etc/homekhelper/container-volume-roots.json")
    registry_lock_path = Path("/etc/homekhelper/.container-volume-roots.lock")
    mount_registry_path = Path("/etc/homekhelper/storage-mounts.json")
    mount_registry_lock_path = Path("/etc/homekhelper/.storage-mounts.lock")
    registry_backup = TEST_STAGE / "registry.backup"
    registry_lock_backup = TEST_STAGE / "registry-lock.backup"
    mount_registry_backup = TEST_STAGE / "mount-registry.backup"
    mount_registry_lock_backup = TEST_STAGE / "mount-registry-lock.backup"
    registry_metadata = None
    registry_hash = None
    registry_lock_metadata = None
    registry_lock_hash = None
    mount_registry_metadata = None
    mount_registry_hash = None
    mount_registry_lock_metadata = None
    mount_registry_lock_hash = None
    loops: list[str] = []
    mounted: list[tuple[str, Path]] = []
    registered: list[str] = []
    api: Api | None = None
    app_saved = False
    workload_create_attempted = False
    migration_succeeded = False
    cleanup_errors: list[str] = []
    image_ref = ""

    try:
        if registry_path.exists():
            if registry_path.is_symlink() or not registry_path.is_file():
                raise RuntimeError("managed volume root registry is not a regular file")
            shutil.copy2(registry_path, registry_backup)
            registry_metadata = (registry_path.stat().st_uid, registry_path.stat().st_gid, registry_path.stat().st_mode)
            registry_hash = hashlib.sha256(registry_path.read_bytes()).hexdigest()
        if registry_lock_path.exists():
            if registry_lock_path.is_symlink() or not registry_lock_path.is_file():
                raise RuntimeError("managed volume root lock is not a regular file")
            shutil.copy2(registry_lock_path, registry_lock_backup)
            registry_lock_metadata = (
                registry_lock_path.stat().st_uid,
                registry_lock_path.stat().st_gid,
                registry_lock_path.stat().st_mode,
            )
            registry_lock_hash = hashlib.sha256(registry_lock_path.read_bytes()).hexdigest()
        if mount_registry_path.exists():
            if mount_registry_path.is_symlink() or not mount_registry_path.is_file():
                raise RuntimeError("storage mount registry is not a regular file")
            shutil.copy2(mount_registry_path, mount_registry_backup)
            mount_registry_metadata = (mount_registry_path.stat().st_uid, mount_registry_path.stat().st_gid, mount_registry_path.stat().st_mode)
            mount_registry_hash = hashlib.sha256(mount_registry_path.read_bytes()).hexdigest()
        if mount_registry_lock_path.exists():
            if mount_registry_lock_path.is_symlink() or not mount_registry_lock_path.is_file():
                raise RuntimeError("storage mount registry lock is not a regular file")
            shutil.copy2(mount_registry_lock_path, mount_registry_lock_backup)
            mount_registry_lock_metadata = (
                mount_registry_lock_path.stat().st_uid,
                mount_registry_lock_path.stat().st_gid,
                mount_registry_lock_path.stat().st_mode,
            )
            mount_registry_lock_hash = hashlib.sha256(mount_registry_lock_path.read_bytes()).hexdigest()

        api = Api(BASE_URL, USERNAME, PASSWORD)
        source_loop, source_mount = make_btrfs_root(source_image, SOURCE_ROOT_ID, api)
        loops.append(source_loop)
        mounted.append((SOURCE_ROOT_ID, source_mount))
        target_loop, target_mount = make_btrfs_root(target_image, TARGET_ROOT_ID, api)
        loops.append(target_loop)
        mounted.append((TARGET_ROOT_ID, target_mount))

        image_result = json.loads(
            checked(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", IMAGE_TAG])
        )
        image_ref = next((item for item in image_result if "@sha256:" in item), None)
        if not image_ref:
            raise RuntimeError(f"test Docker image has no immutable digest: {IMAGE_TAG}")

        roots = api.operation("storage.core", "list_workload_roots", {})
        root_ids = {root.get("id") for root in roots if isinstance(root, dict)}
        if SOURCE_ROOT_ID in root_ids or TARGET_ROOT_ID in root_ids:
            raise RuntimeError("generated migration storage-root ID already exists")
        source_root = api.operation(
            "storage.core", "register_workload_root", {"id": SOURCE_ROOT_ID, "mount_path": str(source_mount)}
        )
        registered.append(SOURCE_ROOT_ID)
        target_root = api.operation(
            "storage.core", "register_workload_root", {"id": TARGET_ROOT_ID, "mount_path": str(target_mount)}
        )
        registered.append(TARGET_ROOT_ID)
        source_directory = Path(source_root["directory"])
        target_directory = Path(target_root["directory"])
        expected_source = source_directory / APP_ID / VOLUME_NAME
        expected_target = target_directory / APP_ID / VOLUME_NAME

        catalog = {
            "manifest_version": 1,
            "id": APP_ID,
            "name": APP_NAME,
            "runtime": "docker",
            "description": "Disposable browser/API Btrfs volume migration fixture",
            "package": {
                "format_version": 1,
                "image": image_ref,
                "deployment": {
                    "volumes": [{
                        "name": VOLUME_NAME,
                        "mount_path": CONTAINER_PATH,
                        "storage_root": SOURCE_ROOT_ID,
                        "btrfs_compression": "zstd",
                    }],
                },
            },
        }
        api.operation("apps.core", "upsert_catalog", catalog)
        app_saved = True
        api.operation("apps.core", "upsert", {
            "id": APP_ID,
            "name": APP_NAME,
            "url": "https://storage-migration.invalid/",
            "embed_url": None,
            "icon": None,
            "enabled": True,
        })
        workload_create_attempted = True
        api.operation("containers.docker", "create", {
            "id": APP_ID,
            "image": image_ref,
            "volumes": catalog["package"]["deployment"]["volumes"],
        })
        api.operation("containers.docker", "start", {"id": APP_ID})
        expected_source.mkdir(parents=True, exist_ok=True)
        marker = expected_source / "migration-marker.txt"
        marker.write_bytes(TEST_MARKER)
        marker_hash = digest(marker)
        original = runtime_row(api)
        original_id = str(original.get("ID") or original.get("Id") or original.get("id") or "")
        original_state = str(original.get("State") or original.get("state") or "").lower()
        if not original_id or not original_state.startswith(("up", "running")):
            raise RuntimeError("fixture Docker workload is not running before UI migration")

        browser_result = browser_migration(api, source_directory, target_directory, original_id)
        if not isinstance(browser_result.get("observation"), dict):
            raise RuntimeError(f"browser migration returned no convergence receipt: {browser_result}")

        inspected = json.loads(checked(["docker", "inspect", APP_ID]))
        if len(inspected) != 1:
            raise RuntimeError("Docker inspect did not return exactly one migrated workload")
        migrated_mount = next(
            (
                item
                for item in inspected[0].get("Mounts", [])
                if item.get("Destination") == CONTAINER_PATH
            ),
            None,
        )
        if migrated_mount is None or Path(migrated_mount.get("Source", "")).resolve() != expected_target.resolve():
            raise RuntimeError(
                "Docker workload is not bound to the migrated managed-volume destination: "
                f"{migrated_mount}"
            )

        updated = api.operation("apps.core", "list_catalog", {})
        entry = next((item for item in updated if item.get("id") == APP_ID), None)
        if entry is None:
            raise RuntimeError("migrated app disappeared from the catalog")
        volume = entry["package"]["deployment"]["volumes"][0]
        if volume.get("storage_root") != TARGET_ROOT_ID:
            raise RuntimeError("catalog does not point to the migrated Btrfs root")
        if digest(expected_source / "migration-marker.txt") != marker_hash:
            raise RuntimeError("original source data changed during volume migration")
        if digest(expected_target / "migration-marker.txt") != marker_hash:
            raise RuntimeError("destination volume did not preserve the source data")
        if not checked(["btrfs", "subvolume", "show", str(expected_source)]).strip():
            raise RuntimeError("original Btrfs subvolume was not retained")
        checked(["btrfs", "subvolume", "show", str(expected_target)])
        compression = str(checked(["btrfs", "property", "get", str(expected_target), "compression"]))
        if "compression=zstd" not in compression:
            raise RuntimeError(f"destination compression was not applied: {compression.strip()}")
        migration_succeeded = True
        print(json.dumps({
            "browser": browser_result,
            "source_data_sha256": marker_hash,
            "target_data_sha256": digest(expected_target / "migration-marker.txt"),
            "source_retained": True,
            "destination_compression": compression.strip(),
        }, indent=2))
    finally:
        if api is not None and (app_saved or workload_create_attempted):
            try:
                api.operation("containers.docker", "remove", {"id": APP_ID})
            except Exception as error:
                cleanup_errors.append(f"remove test workload: {error}")
        if api is not None and app_saved:
            for root_id in (SOURCE_ROOT_ID, TARGET_ROOT_ID):
                try:
                    cleanup_catalog = {
                        "manifest_version": 1,
                        "id": APP_ID,
                        "name": APP_NAME,
                        "runtime": "docker",
                        "description": "Disposable browser/API Btrfs volume migration fixture",
                        "package": {
                            "format_version": 1,
                            "image": image_ref,
                            "deployment": {
                                "volumes": [{
                                    "name": VOLUME_NAME,
                                    "mount_path": CONTAINER_PATH,
                                    "storage_root": root_id,
                                    "btrfs_compression": "zstd",
                                }],
                            },
                        },
                    }
                    api.operation("apps.core", "upsert_catalog", cleanup_catalog)
                    api.operation("containers.docker", "purge_managed_volumes", {
                        "id": APP_ID,
                        "volumes": cleanup_catalog["package"]["deployment"]["volumes"],
                        "confirmation": f"PURGE MANAGED VOLUMES {APP_ID}",
                    })
                except Exception as error:
                    cleanup_errors.append(f"purge root {root_id}: {error}")
            try:
                api.operation("apps.core", "remove", {"id": APP_ID})
                api.operation("apps.core", "remove_catalog", {"id": APP_ID})
            except Exception as error:
                cleanup_errors.append(f"remove app metadata: {error}")
        if api is not None:
            for root_id in reversed(registered):
                try:
                    api.operation("storage.core", "unregister_workload_root", {"id": root_id})
                except Exception as error:
                    cleanup_errors.append(f"unregister root {root_id}: {error}")
        for mount_id, mount_path in reversed(mounted):
            try:
                if api is None:
                    raise RuntimeError("authenticated storage API is unavailable during cleanup")
                api.operation("storage.mount", "unmount", {"id": mount_id})
                mount_path.rmdir()
            except Exception as error:
                cleanup_errors.append(f"unmount {mount_id}: {error}")
        for _, mount_path in mounted:
            try:
                unit_name = str(checked([
                    "systemd-escape", "--path", "--suffix=mount", str(mount_path)
                ])).strip()
                dropin_directory = Path("/etc/systemd/system") / f"{unit_name}.d"
                if dropin_directory.exists():
                    dropin_directory.rmdir()
            except Exception as error:
                cleanup_errors.append(f"remove test mount drop-in directory for {mount_path}: {error}")
        for loop in reversed(loops):
            try:
                checked(["losetup", "--detach", loop])
            except Exception as error:
                cleanup_errors.append(f"detach {loop}: {error}")
        if not cleanup_errors:
            for state_path, backup_path, expected_hash, expected_metadata, description in (
                (registry_path, registry_backup, registry_hash, registry_metadata, "registry"),
                (
                    registry_lock_path,
                    registry_lock_backup,
                    registry_lock_hash,
                    registry_lock_metadata,
                    "registry lock",
                ),
                (mount_registry_path, mount_registry_backup, mount_registry_hash, mount_registry_metadata, "storage mount registry"),
                (
                    mount_registry_lock_path,
                    mount_registry_lock_backup,
                    mount_registry_lock_hash,
                    mount_registry_lock_metadata,
                    "storage mount registry lock",
                ),
            ):
                if backup_path.exists():
                    shutil.copy2(backup_path, state_path)
                    os.chown(state_path, expected_metadata[0], expected_metadata[1])
                    os.chmod(state_path, expected_metadata[2] & 0o7777)
                    actual_metadata = (
                        state_path.stat().st_uid,
                        state_path.stat().st_gid,
                        state_path.stat().st_mode,
                    )
                    actual_hash = hashlib.sha256(state_path.read_bytes()).hexdigest()
                    if actual_hash != expected_hash or actual_metadata != expected_metadata:
                        cleanup_errors.append(
                            f"managed-volume {description} did not return to its original bytes and metadata"
                        )
                elif state_path.exists():
                    remove_created_empty_state = False
                    if expected_hash is None and state_path.is_file() and not state_path.is_symlink():
                        if description == "storage mount registry":
                            remove_created_empty_state = not json.loads(
                                state_path.read_text(encoding="utf-8")
                            ).get("mounts", {})
                        elif description == "registry":
                            remove_created_empty_state = not json.loads(
                                state_path.read_text(encoding="utf-8")
                            ).get("roots", {})
                        elif description.endswith("lock"):
                            remove_created_empty_state = state_path.stat().st_size == 0
                    if remove_created_empty_state:
                        state_path.unlink()
                    else:
                        cleanup_errors.append(
                            f"managed-volume {description} did not return to its original absent state"
                        )
        if not cleanup_errors:
            shutil.rmtree(TEST_STAGE, ignore_errors=False)
        else:
            print(f"Preserving failed migration test stage for inspection: {TEST_STAGE}", file=sys.stderr)
            for error in cleanup_errors:
                print(f"Cleanup issue: {error}", file=sys.stderr)
        if cleanup_errors and migration_succeeded:
            raise RuntimeError("migration succeeded but cleanup did not completely restore guest state")


if __name__ == "__main__":
    run()
