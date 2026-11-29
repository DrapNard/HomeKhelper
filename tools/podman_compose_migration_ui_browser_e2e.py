#!/usr/bin/env python3
"""Exercise a real two-service Podman Compose/Btrfs migration in a disposable VM.

This acceptance case uses only guest-local loop images, a pinned image already present in the
guest, and a browser session against the installed HomeKhelper UI. It deliberately does not
build the daemon or modify VM backing disks.
"""

from __future__ import annotations

import json
import hashlib
import copy
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import storage_migration_ui_browser_e2e as migration  # noqa: E402
import ui_browser_vm_e2e as browser  # noqa: E402


GATE = os.environ.get("HOMEKHELPER_RUN_PODMAN_COMPOSE_MIGRATION_UI_VM_E2E")
TOKEN = secrets.token_hex(5)
STACK_ID = f"podmig-{TOKEN}"
STACK_NAME = f"Podman migration {TOKEN}"
APP_IDS = [f"{STACK_ID}-web", f"{STACK_ID}-worker"]
APP_NAMES = [f"Podman migration web {TOKEN}", f"Podman migration worker {TOKEN}"]
ROOT_IDS = [f"pm-src-{TOKEN}", f"pm-dst-{TOKEN}"]
VOLUMES = ["web-data", "worker-data"]
CONTAINER_PATHS = ["/data", "/data"]
MARKERS = [b"podman web migration fixture\n", b"podman worker migration fixture\n"]
IMAGE_TAG = os.environ.get("HOMEKHELPER_PODMAN_MIGRATION_IMAGE", "nginx:1.27.3-alpine")
BASE_URL = migration.BASE_URL
TEST_STAGE = Path(f"/var/tmp/homekhelper-podman-compose-migration-{TOKEN}")


def command(args: list[str]) -> str:
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE, timeout=180).stdout


STATE_PATHS = [
    Path("/etc/homekhelper/container-volume-roots.json"),
    Path("/etc/homekhelper/.container-volume-roots.lock"),
    Path("/etc/homekhelper/storage-mounts.json"),
    Path("/etc/homekhelper/.storage-mounts.lock"),
]


def backup_state(stage: Path) -> dict[Path, dict | None]:
    state = {}
    for index, path in enumerate(STATE_PATHS):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise RuntimeError(f"refusing non-regular HomeKhelper state file: {path}")
        if path.exists():
            backup = stage / f"state-{index}.backup"
            shutil.copy2(path, backup)
            metadata = path.stat()
            state[path] = {"backup": backup, "uid": metadata.st_uid, "gid": metadata.st_gid,
                           "mode": metadata.st_mode & 0o7777,
                           "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        else:
            state[path] = None
    return state


def restore_state(state: dict[Path, dict | None]) -> None:
    for path, saved in state.items():
        if saved is None:
            if path.exists():
                if path.is_symlink() or not path.is_file():
                    raise RuntimeError(f"unexpected HomeKhelper state object after test: {path}")
                if path.stat().st_size and not path.name.endswith(".lock"):
                    try:
                        content = json.loads(path.read_text(encoding="utf-8"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        content = None
                    empty_registry = isinstance(content, dict) and all(
                        not value for key, value in content.items() if key in {"roots", "mounts"}
                    ) and bool({"roots", "mounts"} & content.keys())
                    if not empty_registry and content != {}:
                        raise RuntimeError(f"new HomeKhelper state file is not empty; preserving it: {path}")
                path.unlink()
            continue
        shutil.copy2(saved["backup"], path)
        os.chown(path, saved["uid"], saved["gid"])
        os.chmod(path, saved["mode"])
        if hashlib.sha256(path.read_bytes()).hexdigest() != saved["sha256"]:
            raise RuntimeError(f"HomeKhelper state file did not restore byte-for-byte: {path}")


def runtime_inventory(api: migration.Api) -> dict[str, dict]:
    result = api.operation("containers.podman", "list", {})
    output = result.get("output", "") if isinstance(result, dict) else ""
    rows = []
    try:
        decoded = json.loads(output)
    except json.JSONDecodeError:
        decoded = None
    if isinstance(decoded, list):
        rows = [item for item in decoded if isinstance(item, dict)]
    else:
        for line in output.splitlines():
            try:
                item = json.loads(line)
                rows.extend(item if isinstance(item, list) else [item] if isinstance(item, dict) else [])
            except json.JSONDecodeError:
                continue
    found = {}
    for app_id in APP_IDS:
        row = next((item for item in rows if app_id in str(
            item.get("Names", item.get("names", item.get("Name", item.get("name", ""))))
        )), None)
        if row is not None:
            found[app_id] = row
    return found


def podman_runtime_status(api: migration.Api) -> dict:
    status = api.operation("system.core", "podman.status", {})
    if not isinstance(status, dict) or not isinstance(status.get("enabled"), bool):
        raise RuntimeError(f"system.core returned an invalid Podman runtime status: {status!r}")
    return status


def wait_for_podman_runtime(api: migration.Api, enabled: bool) -> None:
    deadline = time.monotonic() + 90
    last_error = "HomeKhelper API has not restarted yet"
    while time.monotonic() < deadline:
        try:
            subprocess.run(
                ["curl", "--fail", "--silent", "--show-error", "--max-time", "2",
                 f"{BASE_URL}/api/v1/health"],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                timeout=3,
            )
            status = podman_runtime_status(api)
            if status.get("enabled") != enabled:
                last_error = f"Podman runtime status did not converge: {status!r}"
            elif enabled:
                plugins = api.request("GET", "/api/v1/plugins", csrf=False)
                ids = {item.get("id") for item in plugins if isinstance(item, dict)} if isinstance(plugins, list) else set()
                if "containers.podman" in ids:
                    api.operation("containers.podman", "list", {})
                    return
                last_error = "Podman is enabled but containers.podman is not registered"
            else:
                return
        except Exception as error:
            last_error = str(error)
        time.sleep(1)
    raise RuntimeError(f"Podman runtime activation/restoration did not converge: {last_error}")


def identity(row: dict) -> str:
    return str(row.get("ID") or row.get("Id") or row.get("id") or "")


def running(row: dict) -> bool:
    return str(row.get("State") or row.get("state") or "").lower().startswith(("up", "running"))


def catalog_entries(api: migration.Api) -> dict[str, dict]:
    entries = api.operation("apps.core", "list_catalog", {})
    return {entry["id"]: entry for entry in entries if entry.get("id") in APP_IDS}


def retire_catalog_volume(api: migration.Api, app_id: str, volume_name: str) -> None:
    entries = api.operation("apps.core", "list_catalog", {})
    entry = next((item for item in entries if item.get("id") == app_id), None)
    if entry is None:
        return
    deployment = (entry.get("package") or {}).get("deployment") or {}
    volumes = deployment.get("volumes") or []
    if not any(volume.get("name") == volume_name for volume in volumes):
        return
    api.request(
        "POST",
        f"/api/v1/apps/catalog/{app_id}/volumes/{volume_name}/retire",
        {
            "request_id": str(uuid.uuid4()),
            "expected_entry": entry,
            "confirmation": f"RETIRE MANAGED VOLUME {app_id}/{volume_name}",
        },
    )


def cleanup_managed_volume(
    api: migration.Api, app_id: str, volume_name: str, volume_index: int
) -> None:
    """Purge the non-declared test copy, then retire the declared test volume.

    The purge operation intentionally accepts only a volume present in the installed
    workload declaration. After a migration, that declaration points to the destination,
    so purging the source directly is rejected. Temporarily declare the exact source copy,
    purge it through the runtime API, restore the original declaration, then use the
    receipt-aware retirement endpoint to remove the declared copy and its metadata.
    """
    entries = api.operation("apps.core", "list_catalog", {})
    entry = next((item for item in entries if item.get("id") == app_id), None)
    if entry is None:
        return

    deployment = (entry.get("package") or {}).get("deployment") or {}
    volumes = deployment.get("volumes") or []
    matches = [volume for volume in volumes if volume.get("name") == volume_name]
    if len(matches) != 1:
        raise RuntimeError(f"catalog must declare exactly one {volume_name} volume for {app_id}")

    original_volume = matches[0]
    declared_root = original_volume.get("storage_root")
    expected_mount = CONTAINER_PATHS[volume_index]
    if (
        declared_root not in ROOT_IDS
        or original_volume.get("mount_path") != expected_mount
        or original_volume.get("btrfs_compression") != "zstd"
    ):
        raise RuntimeError(f"refusing to clean an unexpected managed volume declaration for {app_id}")

    # A successful migration can leave the old source copy beside the catalog's current
    # destination. Purge only that other, explicitly named test root using a declaration
    # that matches the exact volume being removed.
    other_root = next(root_id for root_id in ROOT_IDS if root_id != declared_root)
    temporary_entry = copy.deepcopy(entry)
    temporary_volumes = temporary_entry["package"]["deployment"]["volumes"]
    temporary_volume = next(volume for volume in temporary_volumes if volume.get("name") == volume_name)
    temporary_volume["storage_root"] = other_root

    errors = []
    try:
        api.operation("apps.core", "upsert_catalog", temporary_entry)
        verified = next(
            (item for item in catalog_entries(api).values() if item.get("id") == app_id), None
        )
        verified_volumes = ((verified or {}).get("package") or {}).get("deployment", {}).get("volumes", [])
        if not any(
            volume.get("name") == volume_name and volume.get("storage_root") == other_root
            for volume in verified_volumes
        ):
            raise RuntimeError(f"catalog did not switch to the exact cleanup root for {app_id}")
        api.operation("containers.podman", "purge_managed_volumes", {
            "id": app_id,
            "volumes": [temporary_volume],
            "confirmation": f"PURGE MANAGED VOLUMES {app_id}",
        })
    except Exception as error:
        errors.append(f"purge non-declared root {other_root}: {error}")
    finally:
        try:
            api.operation("apps.core", "upsert_catalog", entry)
            restored = next(
                (item for item in catalog_entries(api).values() if item.get("id") == app_id), None
            )
            restored_volumes = ((restored or {}).get("package") or {}).get("deployment", {}).get("volumes", [])
            if not any(
                volume.get("name") == volume_name and volume.get("storage_root") == declared_root
                for volume in restored_volumes
            ):
                raise RuntimeError(f"catalog declaration was not restored for {app_id}")
        except Exception as error:
            errors.append(f"restore catalog declaration: {error}")
    if errors:
        raise RuntimeError("; ".join(errors))

    retire_catalog_volume(api, app_id, volume_name)
    remaining = next((item for item in catalog_entries(api).values() if item.get("id") == app_id), None)
    remaining_volumes = ((remaining or {}).get("package") or {}).get("deployment", {}).get("volumes", [])
    if any(volume.get("name") == volume_name for volume in remaining_volumes):
        raise RuntimeError(f"retirement left managed-volume metadata for {app_id}/{volume_name}")


def browser_migrate(api: migration.Api, target_root: str, inject_second_copy_failure: bool) -> dict:
    profile = Path(f"/tmp/homekhelper-podman-migration-{TOKEN}")
    reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    reservation.bind(("127.0.0.1", 0))
    port = reservation.getsockname()[1]
    reservation.close()
    process, stderr = browser.start_chromium(profile, port, BASE_URL)
    devtools = None
    try:
        devtools = browser.connect_browser(process, port, BASE_URL, stderr, "Compose migration browser did not start")
        devtools.command("Page.enable")
        devtools.command("Network.enable")
        devtools.capture_navigation_network = True
        browser.navigate_browser(devtools, process, stderr, BASE_URL)
        login = json.loads(browser.evaluate(devtools, f"""(async()=>{{
          const r=await fetch('/api/v1/auth/login',{{method:'POST',headers:{{'content-type':'application/json'}},
            body:JSON.stringify({{username:{json.dumps(migration.USERNAME)},password:{json.dumps(migration.PASSWORD)}}})}});
          return JSON.stringify({{status:r.status,body:await r.json()}});
        }})()"""))
        if login["status"] != 200 or not login["body"].get("csrf_token"):
            raise RuntimeError("browser could not establish an authenticated HomeKhelper session")
        browser.evaluate(devtools, f"sessionStorage.setItem('homekhelper.csrf',{json.dumps(login['body']['csrf_token'])})")
        browser.navigate_browser(devtools, process, stderr, BASE_URL)
        expression = f"""(async()=>{{
          const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
          const csrf=sessionStorage.getItem('homekhelper.csrf');
          const request=(url,options={{}})=>fetch(url,{{...options,credentials:'same-origin',headers:{{'x-csrf-token':csrf,...(options.headers||{{}})}}}});
          const apiTrace=()=>performance.getEntriesByType('resource').filter(x=>x.name.includes('/api/v1/')).slice(-16).map(x=>new URL(x.name).pathname+':'+Math.round(x.duration)+'ms').join(', ');
          let initialized=false;
          for(let i=0;i<600;i++){{
            await delay(100);
            const signedIn=document.querySelector('#logout span:last-child')?.textContent.trim()=== {json.dumps(migration.USERNAME)};
            const serverReady=document.querySelector('#server-status')?.textContent.trim()==='Server online';
            const appsNav=[...document.querySelectorAll('#nav button')].find(b=>b.getAttribute('aria-label')==='Apps');
            if(signedIn&&serverReady&&appsNav){{initialized=true;break;}}
          }}
          if(!initialized) throw Error(`HomeKhelper workspace did not finish session initialization before navigation; account: ${{document.querySelector('#logout span:last-child')?.textContent||'missing'}}; status: ${{document.querySelector('#server-status')?.textContent||'missing'}}; APIs: ${{apiTrace()}}`);
          const nav=[...document.querySelectorAll('#nav button')].find(b=>b.getAttribute('aria-label')==='Apps');
          if(!nav) throw Error('Apps workspace is unavailable'); nav.click();
          let appsWorkspace=false;
          for(let i=0;i<100;i++){{
            await delay(100);
            if(document.querySelector('#page-title')?.textContent.trim()==='Apps'&&document.querySelector('#plugin-page')&&!document.querySelector('#plugin-page').hidden){{appsWorkspace=true;break;}}
          }}
          if(!appsWorkspace) throw Error(`Apps navigation did not activate after workspace initialization; title: ${{document.querySelector('#page-title')?.textContent||'missing'}}; APIs: ${{apiTrace()}}`);
          let cards=[],card=null,edit=null;
          // Apps waits for several authorized plugin inventories before replacing the initial
          // workspace shell. On a one-vCPU Debian guest the full render can exceed the old
          // eight-second window even though the API and workload are healthy.
          for(let i=0;i<300;i++){{
            await delay(100);
            cards=[...document.querySelectorAll('#plugin-page .app-manager-card')].filter(c=>c.textContent.includes({json.dumps(STACK_NAME)}));
            card=cards.find(c=>[...c.querySelectorAll('button')].some(b=>b.textContent.trim()==='Edit Compose'));
            edit=[...(card?.querySelectorAll('button')||[])].find(b=>b.textContent.trim()==='Edit Compose');
            if(edit) break;
          }}
          if(!edit) throw Error(`installed Podman stack editor is not visible after waiting 30 seconds; matching cards: ${{cards.length}}; page: ${{document.querySelector('#plugin-page')?.innerText.slice(0,1200)||'missing'}}; APIs: ${{apiTrace()}}`);
          if(edit.disabled) throw Error(`installed Podman stack editor is disabled: ${{edit.title||'runtime capability unavailable'}}`);
          edit.click();
          let form=null,textarea=null,editorError='';
          for(let i=0;i<300;i++){{
            await delay(100);
            form=document.querySelector('#plugin-page .manager-editor form.manager-form');
            textarea=form?.querySelector('textarea[name="compose-document"]');
            if(textarea)break;
            editorError=document.querySelector('#plugin-page .ui-alert--danger:not([hidden])')?.textContent||'';
            if(editorError)break;
          }}
          if(!textarea) throw Error(editorError?`Compose editor failed: ${{editorError}}`:'installed Compose document editor did not render after waiting 30 seconds');
          const composeDocument=JSON.parse(textarea.value);
          for(const volume of Object.values(composeDocument.volumes||{{}})) volume['x-homekhelper'].storage_root={json.dumps(target_root)};
          textarea.value=JSON.stringify(composeDocument,null,2); textarea.dispatchEvent(new Event('input',{{bubbles:true}}));
          const clickText=(root,text)=>{{const b=[...root.querySelectorAll('button')].find(x=>x.textContent.trim()===text);if(!b)throw Error(`button ${{text}} unavailable`);b.click();}};
          clickText(form,'Preview changes');
          let preview=null; for(let i=0;i<120;i++){{await delay(100);preview=form.querySelector('section.manager-form:not([hidden])');if(preview?.querySelector('[name="confirm-compose-update"]'))break;}}
          if(!preview?.querySelector('[name="confirm-compose-update"]')) throw Error('Compose preview did not complete');
          const check=preview.querySelector('[name="confirm-compose-update"]'); check.checked=true; check.dispatchEvent(new Event('change',{{bubbles:true}}));
          const applyText=preview.querySelector('[name="apply-confirmation"]'); if(!applyText) throw Error('stack apply confirmation missing');
          applyText.value=`APPLY COMPOSE STACK {STACK_ID}`;
          const volumeText=preview.querySelector('[name="volume-confirmation"]');
          if(!volumeText) throw Error('managed volume confirmation missing'); volumeText.value=`APPLY STACK VOLUMES {STACK_ID}`;
          const priorFetch=window.fetch.bind(window); let copyCount=0,receiptLookupCount=0,lostCommittedCopy=false;
          if({str(inject_second_copy_failure).lower()}) window.fetch=async(input,options={{}})=>{{
            const url=typeof input==='string'?input:input.url;
            const isCopy=url.includes('/api/v1/plugins/storage.core/operations/copy_managed_volume');
            if(isCopy)copyCount++;
            if(url.includes('/api/v1/plugins/storage.core/operations/list_managed_volume_copies'))receiptLookupCount++;
            const response=await priorFetch(input,options);
            if(isCopy&&copyCount===2&&response.ok){{lostCommittedCopy=true;return new Response(JSON.stringify({{error:'test injected lost response after provider commit'}}),{{status:500,headers:{{'content-type':'application/json'}}}});}}
            return response;
          }};
          const applyButton=[...form.querySelectorAll('button')].find(x=>x.textContent.trim()==='Apply stack changes');
          const composeEditor=form.closest('.manager-editor');
          const wasApplyDisabled=applyButton?.disabled??true;
          clickText(form,'Apply stack changes');
          if(wasApplyDisabled) return JSON.stringify({{copyCount,receiptLookupCount,lostCommittedCopy,wasApplyDisabled,formText:form.innerText}});
          let editorStillRunning=true,lastMigrationStatus='',lastToast='',migrationReady=false;
          // Two real Btrfs send/receive copies on a one-vCPU guest can take longer than the
          // previous 90-second polling window. Keep the browser alive until the UI returns to
          // the Apps manager, but fail explicitly if server state converges without UI completion.
          for(let i=0;i<720;i++){{
            await delay(250);
            const dialog=document.querySelector('#host-access-dialog');
            if(dialog?.open&&!dialog.dataset.e2eSubmitted){{dialog.dataset.e2eSubmitted='true';const auth=document.querySelector('#host-access-form');auth.elements.password.value={json.dumps(migration.PASSWORD)};auth.elements.acknowledged.checked=true;auth.requestSubmit();}}
            const error=form.querySelector('.ui-alert--danger:not([hidden])');
            if(error){{ if({str(inject_second_copy_failure).lower()})return JSON.stringify({{error:error.textContent,copyCount,receiptLookupCount,lostCommittedCopy,migrationStatus:preview.querySelector('[role="status"]')?.innerText}}); throw Error(`migration UI error: ${{error.textContent}}`); }}
            if(!{str(inject_second_copy_failure).lower()}){{
              const [catalogResponse,runtimeResponse]=await Promise.all([
                request('/api/v1/plugins/apps.core/operations/list_catalog',{{method:'POST',headers:{{'content-type':'application/json'}},body:'{{}}'}}),
                request('/api/v1/plugins/containers.podman/operations/list',{{method:'POST',headers:{{'content-type':'application/json'}},body:'{{}}'}})]);
              const entries=await catalogResponse.json(), runtimeOutput=String((await runtimeResponse.json()).output||'');let rows=[];
              try{{const decoded=JSON.parse(runtimeOutput);rows=Array.isArray(decoded)?decoded:[];}}catch{{rows=runtimeOutput.split('\\n').filter(Boolean).map(x=>{{try{{return JSON.parse(x)}}catch{{return null}}}}).flat().filter(Boolean);}}
              const ready={json.dumps(APP_IDS)}.every(id=>{{const e=entries.find(x=>x.id===id),v=e?.package?.deployment?.volumes?.[0];const w=rows.find(x=>String(x.Names||x.names||x.Name||x.name||'').includes(id));return v?.storage_root==={json.dumps(target_root)}&&w&&/^(up|running)/i.test(String(w.State||w.state||''))&&String(w.ID||w.Id||w.id)!=={json.dumps('')}}});
              editorStillRunning=Boolean(composeEditor?.isConnected);
              lastMigrationStatus=preview.querySelector('[role="status"]')?.innerText||'';
              lastToast=document.querySelector('#toast')?.innerText||'';
              if(ready&&!editorStillRunning){{migrationReady=true;return JSON.stringify({{copyCount,ready:true,editorStillRunning,migrationStatus:lastMigrationStatus,toast:lastToast}});}}
            }}
          }}
          const resourceTrace=performance.getEntriesByType('resource').filter(x=>x.name.includes('/api/v1/')).slice(-30).map(x=>({{path:new URL(x.name).pathname,duration:Math.round(x.duration),responseStart:Math.round(x.responseStart),responseEnd:Math.round(x.responseEnd),transferSize:x.transferSize}}));
          const diagnostic={{copyCount,receiptLookupCount,lostCommittedCopy,wasApplyDisabled,applyDisabled:applyButton?.disabled,editorStillRunning,migrationReady,migrationStatus:lastMigrationStatus,toast:lastToast,confirmed:preview.querySelector('[name="confirm-compose-update"]')?.checked,applyConfirmation:preview.querySelector('[name="apply-confirmation"]')?.value,volumeConfirmation:preview.querySelector('[name="volume-confirmation"]')?.value,alerts:[...form.querySelectorAll('.ui-alert--danger:not([hidden])')].map(x=>x.innerText),hostAccessDialogOpen:document.querySelector('#host-access-dialog')?.open||false,resourceTrace}};
          return JSON.stringify(diagnostic);
        }})()"""
        result = json.loads(browser.evaluate(devtools, expression, timeout=240))
        require_compose_migration_ui_completion(result, inject_second_copy_failure)
        result["networkEvents"] = [
            {
                "event": event.get("event"),
                "request_id": event.get("request_id"),
                "status": event.get("status"),
                "path": event.get("path"),
            }
            for event in devtools.navigation_events
            if event.get("path", "").startswith("/api/v1/plugins/")
        ][-20:]
        response_summaries = []
        for event in devtools.navigation_events:
            if (
                event.get("event") != "Network.responseReceived"
                or event.get("path") != "/api/v1/plugins/vpn.reverse-proxy/operations/list"
                or not event.get("request_id")
            ):
                continue
            try:
                response_body = devtools.command(
                    "Network.getResponseBody", requestId=event["request_id"]
                )
                payload = response_body.get("body", "")
                if response_body.get("base64Encoded"):
                    payload = base64.b64decode(payload).decode("utf-8")
                parsed = json.loads(payload)
                response_summaries.append(
                    {
                        "status": event.get("status"),
                        "json_type": type(parsed).__name__,
                        "array_length": len(parsed) if isinstance(parsed, list) else None,
                    }
                )
            except Exception as error:
                response_summaries.append(
                    {"status": event.get("status"), "body_error": str(error)[:240]}
                )
        result["reverseProxyResponseSummaries"] = response_summaries
        return result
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


def require_compose_migration_ui_completion(result: dict, inject_second_copy_failure: bool) -> None:
    """Do not let backend convergence disguise an editor that never returned to Apps."""
    if inject_second_copy_failure or result.get("ready") is True:
        return
    raise RuntimeError(
        "Compose migration backend may have converged, but the UI did not report completion "
        "within its 180-second wait: " + json.dumps(result, sort_keys=True)
    )


def main() -> None:
    if GATE != "1":
        raise RuntimeError("set HOMEKHELPER_RUN_PODMAN_COMPOSE_MIGRATION_UI_VM_E2E=1 inside the disposable VM")
    if os.geteuid() != 0:
        raise RuntimeError("this integration must run as root inside the disposable Debian guest")
    if TEST_STAGE.exists() or TEST_STAGE.is_symlink():
        raise RuntimeError(f"generated test path already exists: {TEST_STAGE}")
    TEST_STAGE.mkdir(mode=0o700)
    api = migration.Api(BASE_URL, migration.USERNAME, migration.PASSWORD)
    loops: list[str] = []
    mounts: list[tuple[str, Path]] = []
    registered: list[str] = []
    state_backup = None
    metadata_saved = False
    created_ids: list[str] = []
    image_ref = ""
    podman_enabled_before: bool | None = None
    try:
        if command(["systemd-detect-virt", "--vm"]).strip() not in {"qemu", "kvm"}:
            raise RuntimeError("refusing outside the disposable QEMU/KVM guest")
        if command(["podman", "--version"]).strip() == "":
            raise RuntimeError("Podman is unavailable in the test guest")
        runtime_status = podman_runtime_status(api)
        podman_enabled_before = runtime_status["enabled"]
        if not podman_enabled_before:
            configured = api.operation("system.core", "podman.configure", {"enabled": True})
            if not isinstance(configured, dict) or configured.get("enabled") is not True:
                raise RuntimeError(f"HomeKhelper did not confirm Podman activation: {configured!r}")
            wait_for_podman_runtime(api, True)
        else:
            wait_for_podman_runtime(api, True)
        if not command(["podman", "image", "inspect", "--format", "{{.Digest}}", IMAGE_TAG]).strip():
            raise RuntimeError(f"pinned Podman image is not already present: {IMAGE_TAG}; this harness does not pull")
        inspected = json.loads(command(["podman", "image", "inspect", "--format", "{{json .RepoDigests}}", IMAGE_TAG]))
        image_ref = next((item for item in inspected if "@sha256:" in item), "")
        if not image_ref:
            raise RuntimeError("the preloaded image has no immutable digest")
        state_backup = backup_state(TEST_STAGE)
        source_loop, source_mount = migration.make_btrfs_root(TEST_STAGE / "source.img", ROOT_IDS[0], api)
        loops.append(source_loop); mounts.append((ROOT_IDS[0], source_mount))
        target_loop, target_mount = migration.make_btrfs_root(TEST_STAGE / "target.img", ROOT_IDS[1], api)
        loops.append(target_loop); mounts.append((ROOT_IDS[1], target_mount))
        for root_id, mount in mounts:
            api.operation("storage.core", "register_workload_root", {"id": root_id, "mount_path": str(mount)})
            registered.append(root_id)
        roots = api.operation("storage.core", "list_workload_roots", {})
        root_dirs = {item["id"]: Path(item["directory"]) for item in roots}
        api.operation("containers.podman", "ensure_network", {"id": f"{STACK_ID}-default"})
        metadata_saved = True
        for index, app_id in enumerate(APP_IDS):
            volume = {"name": VOLUMES[index], "mount_path": CONTAINER_PATHS[index],
                      "storage_root": ROOT_IDS[0], "btrfs_compression": "zstd"}
            entry = {"manifest_version": 1, "id": app_id, "name": APP_NAMES[index], "runtime": "podman",
                     "description": "Disposable two-service Podman Compose migration acceptance fixture",
                     "package": {"format_version": 1, "image": image_ref, "deployment": {
                         "volumes": [volume], "networks": [{"name": f"{STACK_ID}-default", "exposure": "internal"}]}}}
            api.operation("apps.core", "upsert_catalog", entry)
            api.operation("apps.core", "upsert", {"id": app_id, "name": APP_NAMES[index],
                "url": f"https://{app_id}.invalid/", "embed_url": None, "icon": None, "enabled": True})
            api.operation("containers.podman", "create", {"id": app_id, "image": image_ref,
                "volumes": [volume], "network": f"{STACK_ID}-default"})
            created_ids.append(app_id)
            api.operation("containers.podman", "start", {"id": app_id})
            data = root_dirs[ROOT_IDS[0]] / app_id / VOLUMES[index]
            data.mkdir(parents=True, exist_ok=True)
            marker = data / "marker.txt"
            marker.write_bytes(MARKERS[index])
            os.setxattr(marker, "user.homekhelper-e2e", f"podman-{index}".encode())
        stack = {"manifest_version": 1, "id": STACK_ID, "name": STACK_NAME, "runtime": "podman",
                 "app_ids": APP_IDS, "network": f"{STACK_ID}-default", "enabled": True}
        api.operation("apps.core", "upsert_stack", stack)
        before = runtime_inventory(api)
        if set(before) != set(APP_IDS) or any(not running(before[item]) for item in APP_IDS):
            raise RuntimeError(f"both initial Podman services must run: {before}")
        original_ids = {item: identity(before[item]) for item in APP_IDS}
        if any(not value for value in original_ids.values()):
            raise RuntimeError("Podman did not return stable runtime identities")

        failed = browser_migrate(api, ROOT_IDS[1], True)
        if (
            failed.get("copyCount") != 2
            or not failed.get("lostCommittedCopy")
            or failed.get("receiptLookupCount", 0) < 1
        ):
            raise RuntimeError(
                "failure injection did not lose the second committed copy response and query its durable receipt: "
                f"{failed}"
            )
        after_failure = runtime_inventory(api)
        catalog_after_failure = catalog_entries(api)
        if set(after_failure) != set(APP_IDS) or any(identity(after_failure[item]) != original_ids[item]
                or not running(after_failure[item]) for item in APP_IDS):
            raise RuntimeError(f"second-copy failure did not restore the complete running source stack: {after_failure}")
        if any(catalog_after_failure[item]["package"]["deployment"]["volumes"][0]["storage_root"] != ROOT_IDS[0]
                for item in APP_IDS):
            raise RuntimeError("failed stack migration changed the catalog root")
        if any((root_dirs[ROOT_IDS[1]] / app_id / VOLUMES[i]).exists() for i, app_id in enumerate(APP_IDS)):
            raise RuntimeError("failed stack migration left a destination volume behind")
        for index, app_id in enumerate(APP_IDS):
            receipts = api.operation(
                "storage.core", "list_managed_volume_copies", {"container": app_id}
            )
            if any(
                receipt.get("container") == app_id
                and receipt.get("volume") == VOLUMES[index]
                and receipt.get("source_root") == ROOT_IDS[0]
                and receipt.get("target_root") == ROOT_IDS[1]
                for receipt in receipts
            ):
                raise RuntimeError(f"rollback left an active storage receipt for {app_id}")

        succeeded = browser_migrate(api, ROOT_IDS[1], False)
        after_success = runtime_inventory(api)
        if set(after_success) != set(APP_IDS) or any(not running(after_success[item])
                or identity(after_success[item]) == original_ids[item] for item in APP_IDS):
            raise RuntimeError(f"successful migration did not replace and start both Podman services: {after_success}")
        for index, app_id in enumerate(APP_IDS):
            source = root_dirs[ROOT_IDS[0]] / app_id / VOLUMES[index]
            target = root_dirs[ROOT_IDS[1]] / app_id / VOLUMES[index]
            if (source / "marker.txt").read_bytes() != MARKERS[index] or (target / "marker.txt").read_bytes() != MARKERS[index]:
                raise RuntimeError(f"source/destination marker mismatch for {app_id}")
            if os.getxattr(source / "marker.txt", "user.homekhelper-e2e") != os.getxattr(target / "marker.txt", "user.homekhelper-e2e"):
                raise RuntimeError(f"Btrfs copy did not preserve the marker xattr for {app_id}")
            record = json.loads(command(["podman", "inspect", app_id]))[0]
            index = APP_IDS.index(app_id)
            binding = next((item for item in record.get("Mounts", []) if item.get("Destination") == CONTAINER_PATHS[index]), None)
            if not binding or Path(binding["Source"]).resolve() != target.resolve():
                raise RuntimeError(f"Podman workload {app_id} is not using its new managed volume")
            compression = command(["btrfs", "property", "get", str(target), "compression"])
            if "compression=zstd" not in compression:
                raise RuntimeError(f"Btrfs compression was not applied to {app_id}: {compression}")
        print(json.dumps({"failed_migration_rollback": failed, "successful_migration": succeeded,
            "original_runtime_ids": original_ids, "replacement_runtime_ids": {key: identity(value) for key, value in after_success.items()},
            "source_retained": True, "podman_network": f"{STACK_ID}-default", "image": image_ref}, indent=2))
    finally:
        errors = []
        for app_id in reversed(created_ids):
            try:
                inventory = runtime_inventory(api)
                if app_id in inventory:
                    if running(inventory[app_id]): api.operation("containers.podman", "stop", {"id": app_id})
                    api.operation("containers.podman", "remove", {"id": app_id})
            except Exception as error: errors.append(f"remove {app_id}: {error}")
        if metadata_saved:
            try: api.operation("apps.core", "remove_stack", {"id": STACK_ID})
            except Exception as error: errors.append(f"remove stack: {error}")
            for app_id in APP_IDS:
                try:
                    api.operation("apps.core", "remove", {"id": app_id})
                except Exception as error: errors.append(f"remove app launcher {app_id}: {error}")
                index = APP_IDS.index(app_id)
                try:
                    cleanup_managed_volume(api, app_id, VOLUMES[index], index)
                except Exception as error:
                    errors.append(f"cleanup managed volume {app_id}/{VOLUMES[index]}: {error}")
                    continue
                try:
                    if any(item.get("id") == app_id for item in api.operation("apps.core", "list_catalog", {})):
                        api.operation("apps.core", "remove_catalog", {"id": app_id})
                except Exception as error:
                    errors.append(f"remove app metadata {app_id}: {error}")
            try:
                api.operation("containers.podman", "remove_network", {"id": f"{STACK_ID}-default"})
            except Exception as error:
                errors.append(f"remove test Podman network: {error}")
        for root_id in reversed(registered):
            try: api.operation("storage.core", "unregister_workload_root", {"id": root_id})
            except Exception as error: errors.append(f"unregister {root_id}: {error}")
        for root_id, mount in reversed(mounts):
            try: api.operation("storage.mount", "unmount", {"id": root_id}); mount.rmdir()
            except Exception as error: errors.append(f"unmount {root_id}: {error}")
        for loop in reversed(loops):
            try: command(["losetup", "--detach", loop])
            except Exception as error: errors.append(f"detach {loop}: {error}")
        try:
            if state_backup is not None:
                restore_state(state_backup)
        except Exception as error: errors.append(f"restore HomeKhelper storage metadata: {error}")
        if podman_enabled_before is not None:
            try:
                runtime_status = podman_runtime_status(api)
                if runtime_status["enabled"] != podman_enabled_before:
                    configured = api.operation(
                        "system.core", "podman.configure", {"enabled": podman_enabled_before}
                    )
                    if not isinstance(configured, dict) or configured.get("enabled") is not podman_enabled_before:
                        raise RuntimeError(f"HomeKhelper did not confirm Podman restoration: {configured!r}")
                    wait_for_podman_runtime(api, podman_enabled_before)
            except Exception as error:
                errors.append(f"restore Podman runtime enabled state: {error}")
        if errors:
            raise RuntimeError("cleanup incomplete; preserve guest evidence at " + str(TEST_STAGE) + ": " + "; ".join(errors))
        import shutil
        shutil.rmtree(TEST_STAGE)


if __name__ == "__main__":
    main()
