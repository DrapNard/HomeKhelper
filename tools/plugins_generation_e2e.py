#!/usr/bin/env python3
"""Exercise signed native/WASM generation plugins through a real daemon API.

Plugin removal through the current hash-only remote-builder protocol does not yet
have a real-daemon E2E fixture. The retired signed-builder fixture is intentionally
not run because its separate builder signing authority is no longer supported.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
DAEMON = Path(os.environ.get("HOMEKHELPER_E2E_DAEMON", ROOT / "target/release/homekhelperd"))
COREC = Path(os.environ.get("HOMEKHELPER_E2E_COREC", ROOT / "target/debug/corec"))
NATIVE_PLUGIN_BINARY = os.environ.get("HOMEKHELPER_E2E_NATIVE_PLUGIN")

# `(module (func (export "run")))`, encoded directly so the test has no WAT compiler dependency.
MINIMAL_WASM = bytes.fromhex("0061736d01000000010401600000030201000707010372756e00000a040102000b")

NATIVE_PLUGIN_SOURCE = r"""
#include <stddef.h>
#include <stdint.h>

typedef struct { const uint8_t *ptr; size_t len; } AbiString;
typedef int32_t (*LifecycleFn)(void);
typedef struct { LifecycleFn init; LifecycleFn start; LifecycleFn stop; } Lifecycle;
typedef struct {
    uint32_t abi_version;
    uint32_t struct_size;
    AbiString id;
    AbiString name;
    AbiString version;
    Lifecycle lifecycle;
} Descriptor;

static int32_t init(void) { return 0; }
static int32_t start(void) { return 0; }
static int32_t stop(void) { return 0; }
static const uint8_t id[] = "generation.native";
static const uint8_t name[] = "Generation Native";
static const uint8_t version[] = "1.0.0";
static Descriptor descriptor = {
    1, sizeof(Descriptor),
    { id, sizeof(id) - 1 },
    { name, sizeof(name) - 1 },
    { version, sizeof(version) - 1 },
    { init, start, stop }
};

__attribute__((visibility("default")))
const Descriptor *homekhelper_plugin_descriptor_v1(void) { return &descriptor; }
"""


def request(base_url: str, path: str, method: str = "GET", body: object | None = None) -> tuple[int, object]:
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["content-type"] = "application/json"
    request_data = urllib.request.Request(base_url + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request_data, timeout=2) as response:
            payload = response.read()
            return response.status, json.loads(payload) if payload else None
    except urllib.error.HTTPError as error:
        payload = error.read()
        return error.code, json.loads(payload) if payload else None


def wait_for_health(base_url: str, process: subprocess.Popen[bytes]) -> None:
    for _ in range(50):
        if process.poll() is not None:
            raise RuntimeError("generation test daemon stopped before becoming healthy")
        try:
            status, _ = request(base_url, "/api/v1/health")
            if status == 200:
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError("generation test daemon did not become healthy")


def external_plugins(base_url: str) -> dict[str, dict[str, object]]:
    status, payload = request(base_url, "/api/v1/plugins/external")
    if status != 200 or not isinstance(payload, list):
        raise RuntimeError(f"external plugin catalogue was unavailable: HTTP {status}")
    return {entry["id"]: entry for entry in payload if isinstance(entry, dict) and "id" in entry}


def main() -> None:
    if os.name != "posix" or not Path("/proc").exists():
        raise SystemExit("plugin generation E2E is Linux-only")
    for binary in (DAEMON, COREC):
        if not binary.is_file():
            raise SystemExit(f"missing built binary: {binary}")
    if not NATIVE_PLUGIN_BINARY and shutil.which("cc") is None:
        raise SystemExit("C compiler is required for the native ABI fixture")

    with tempfile.TemporaryDirectory(prefix="homekhelper-plugin-generation-") as temporary:
        root = Path(temporary)
        source = root / "source"
        source.mkdir()
        wasm_payload = source / "generation.wasm"
        wasm_payload.write_bytes(MINIMAL_WASM)
        native_source = source / "generation_native.c"
        native_payload = source / "generation.native.so"
        if NATIVE_PLUGIN_BINARY:
            shutil.copyfile(NATIVE_PLUGIN_BINARY, native_payload)
        else:
            native_source.write_text(NATIVE_PLUGIN_SOURCE)
            subprocess.run(["cc", "-shared", "-fPIC", "-o", str(native_payload), str(native_source)], check=True)
        (source / "generation.wasm.json").write_text(
            json.dumps(
                {
                    "format_version": 1,
                    "id": "generation.wasm",
                    "name": "Generation WASM",
                    "version": "1.0.0",
                    "kind": "wasm",
                    "payload": "generation.wasm",
                    "source_repository": "example-owner/example-plugin",
                    "source_commit": "a" * 40,
                    "source_manifest_path": "generation.wasm.json",
                    "source_payload_path": "generation.wasm",
                    "source_release_tag": "v1.0.0",
                    "source_release_asset": "generation.wasm",
                    "source_manifest_sha256": "0" * 64,
                    "source_payload_sha256": hashlib.sha256(wasm_payload.read_bytes()).hexdigest(),
                    "export": "run",
                    "capabilities": [],
                    "fuel": 10_000,
                    "max_memory_bytes": 65_536,
                    "dependencies": {"generation.native": "^1.0"},
                }
            )
        )
        (source / "generation.native.json").write_text(
            json.dumps(
                {
                    "format_version": 1,
                    "id": "generation.native",
                    "name": "Generation Native",
                    "version": "1.0.0",
                    "kind": "native",
                    "payload": "generation.native.so",
                    "source_repository": "example-owner/example-plugin",
                    "source_commit": "b" * 40,
                    "source_manifest_path": "generation.native.json",
                    "source_payload_path": "generation.native.so",
                    "source_release_tag": "v1.0.0",
                    "source_release_asset": "generation.native.so",
                    "source_manifest_sha256": "1" * 64,
                    "source_payload_sha256": hashlib.sha256(native_payload.read_bytes()).hexdigest(),
                }
            )
        )
        generation = root / "generation"
        subprocess.run(
            [
                str(COREC),
                "build",
                "--output",
                str(generation),
                "--plugin",
                str(source / "generation.wasm.json"),
                "--plugin",
                str(source / "generation.native.json"),
            ],
            cwd=ROOT,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        manifest = json.loads((generation / "generation.json").read_text())
        # A package payload change must invalidate the generation before the valid
        # artifact is installed or invoked. Keep the tamper isolated to a disposable copy.
        tampered_generation = root / "generation-tampered"
        shutil.copytree(generation, tampered_generation)
        tampered_payload = tampered_generation / "plugins/payloads/generation.wasm.wasm"
        payload_bytes = tampered_payload.read_bytes()
        tampered_payload.write_bytes(bytes([payload_bytes[0] ^ 1]) + payload_bytes[1:])
        verification = subprocess.run(
            [
                str(COREC),
                "verify",
                str(tampered_generation),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        if verification.returncode == 0 or "payload hashes do not match" not in verification.stderr:
            raise RuntimeError(
                "corec did not reject a plugin payload changed after generation creation"
            )

        generation_root = root / "installed"
        install_environment = {
            **os.environ,
            "HOMEKHELPER_ALLOW_UNSAFE_LOCAL_PLUGIN_INSTALL": "1",
        }
        subprocess.run(
            [
                str(COREC),
                "install",
                str(generation),
                "--root",
                str(generation_root),
                "--unsafe-skip-github-release-verification",
            ],
            cwd=ROOT,
            env=install_environment,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        activation_environment = {**os.environ, "HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH": "1"}
        subprocess.run(
            [str(COREC), "activate", manifest["id"], "--root", str(generation_root), "--unsafe-pointer-switch"],
            cwd=ROOT,
            env=activation_environment,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        installed_wasm = generation_root / manifest["id"] / "plugins/payloads/generation.wasm.wasm"
        if hashlib.sha256(installed_wasm.read_bytes()).hexdigest() != manifest["payload_sha256"]["plugins/payloads/generation.wasm.wasm"]:
            raise RuntimeError("installed WASM payload digest differs from the generation manifest")

        reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
        reservation.close()
        base_url = f"http://127.0.0.1:{port}"
        environment = {
            **os.environ,
            "HOMEKHELPER_LISTEN": f"127.0.0.1:{port}",
            "HOMEKHELPER_STATE_PATH": str(root / "homekhelper.db"),
            "HOMEKHELPER_MANAGED_SHARE_ROOT": str(root / "shares"),
            "HOMEKHELPER_GENERATION_ROOT": str(generation_root),
            "HOMEKHELPER_DEV_BOOTSTRAP_AUTH": "true",
        }
        # Simulate a valid persisted pre-upgrade choice that disables a newly required provider.
        # The daemon must remain available, leave the dependent unloaded, then recover the
        # dependency closure when an administrator enables the provider.
        with sqlite3.connect(root / "homekhelper.db") as state:
            state.execute(
                "CREATE TABLE kv (namespace TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(namespace, key))"
            )
            state.executemany(
                "INSERT INTO kv(namespace, key, value) VALUES(?, ?, ?)",
                [
                    ("external-plugin.enabled", "generation.native", "disabled"),
                    ("external-plugin.enabled", "generation.wasm", "enabled"),
                ],
            )
        os.chmod(root / "homekhelper.db", 0o600)
        process = subprocess.Popen([str(DAEMON)], env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            wait_for_health(base_url, process)
            catalogue = external_plugins(base_url)
            if set(catalogue) != {"generation.native", "generation.wasm"}:
                raise RuntimeError(f"unexpected signed plugin catalogue: {catalogue}")
            if catalogue["generation.native"].get("enabled") or catalogue["generation.native"].get("loaded"):
                raise RuntimeError("persistently disabled dependency was unexpectedly loaded")
            if not catalogue["generation.wasm"].get("enabled") or catalogue["generation.wasm"].get("loaded"):
                raise RuntimeError("dependent plugin did not fail closed when its dependency was disabled")
            status, _ = request(
                base_url,
                "/api/v1/plugins/generation.native/enabled",
                "PUT",
                {"enabled": True},
            )
            if status != 200:
                raise RuntimeError(f"could not enable the missing plugin provider: HTTP {status}")
            catalogue = external_plugins(base_url)
            if not all(item.get("enabled") and item.get("loaded") for item in catalogue.values()):
                raise RuntimeError("enabling a provider did not recover its enabled dependency closure")
            status, payload = request(base_url, "/api/v1/plugins/generation.wasm/operations/run", "POST", {})
            if status != 200 or payload != {"status": "completed"}:
                raise RuntimeError(f"signed WASM plugin invocation failed: HTTP {status}, {payload}")
            status, _ = request(
                base_url,
                "/api/v1/plugins/generation.native/enabled",
                "PUT",
                {"enabled": False},
            )
            if status != 409:
                raise RuntimeError(
                    f"provider dependency was disabled while a dependent remained enabled: HTTP {status}"
                )
            for plugin_id in ("generation.wasm", "generation.native"):
                status, _ = request(
                    base_url,
                    f"/api/v1/plugins/{plugin_id}/enabled",
                    "PUT",
                    {"enabled": False},
                )
                if status != 200:
                    raise RuntimeError(f"could not disable signed plugin {plugin_id}: HTTP {status}")
                state = external_plugins(base_url).get(plugin_id, {})
                if state.get("enabled") or state.get("loaded"):
                    raise RuntimeError(f"disabled plugin {plugin_id} remained loaded")
            status, _ = request(
                base_url,
                "/api/v1/plugins/generation.wasm/enabled",
                "PUT",
                {"enabled": True},
            )
            if status != 409:
                raise RuntimeError(
                    f"dependent plugin enabled without its provider: HTTP {status}"
                )
            for plugin_id in ("generation.native", "generation.wasm"):
                status, _ = request(
                    base_url,
                    f"/api/v1/plugins/{plugin_id}/enabled",
                    "PUT",
                    {"enabled": True},
                )
                if status != 200:
                    raise RuntimeError(f"could not re-enable signed plugin {plugin_id}: HTTP {status}")
                state = external_plugins(base_url).get(plugin_id, {})
                if not state.get("enabled") or not state.get("loaded"):
                    raise RuntimeError(f"re-enabled plugin {plugin_id} did not load")
            status, payload = request(base_url, "/api/v1/plugins/generation.wasm/operations/run", "POST", {})
            if status != 200 or payload != {"status": "completed"}:
                raise RuntimeError("WASM plugin did not recover after lifecycle restart")
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            if process.returncode not in (0, -15):
                diagnostics = process.stderr.read().decode(errors="replace")[-2000:]
                raise RuntimeError(f"generation test daemon exited unexpectedly: {diagnostics}")
    print("Signed native/WASM generation plugin API E2E passed.")


if __name__ == "__main__":
    main()
