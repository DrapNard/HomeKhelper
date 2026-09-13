#!/usr/bin/env python3
"""Exercise signed native/WASM generation plugins through a real daemon API."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
DAEMON = ROOT / "target/release/homekhelperd"
COREC = ROOT / "target/debug/corec"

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
    if shutil.which("cc") is None:
        raise SystemExit("C compiler is required for the native ABI fixture")

    with tempfile.TemporaryDirectory(prefix="homekhelper-plugin-generation-") as temporary:
        root = Path(temporary)
        source = root / "source"
        source.mkdir()
        wasm_payload = source / "generation.wasm"
        wasm_payload.write_bytes(MINIMAL_WASM)
        native_source = source / "generation_native.c"
        native_payload = source / "generation.native.so"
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
                    "export": "run",
                    "capabilities": [],
                    "fuel": 10_000,
                    "max_memory_bytes": 65_536,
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
                }
            )
        )
        signing_key = root / "generation.key"
        signing_key.write_bytes(os.urandom(32))
        generation = root / "generation"
        subprocess.run(
            [
                str(COREC),
                "build",
                "--output",
                str(generation),
                "--signing-key",
                str(signing_key),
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
        public_key = root / "generation.public"
        public_key.write_text(manifest["signing_public_key"] + "\n")
        generation_root = root / "installed"
        subprocess.run(
            [str(COREC), "install", str(generation), "--root", str(generation_root), "--trusted-public-key", str(public_key)],
            cwd=ROOT,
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
            raise RuntimeError("installed WASM payload digest differs from signed generation")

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
        process = subprocess.Popen([str(DAEMON)], env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            wait_for_health(base_url, process)
            catalogue = external_plugins(base_url)
            if set(catalogue) != {"generation.native", "generation.wasm"}:
                raise RuntimeError(f"unexpected signed plugin catalogue: {catalogue}")
            if not all(item.get("enabled") and item.get("loaded") for item in catalogue.values()):
                raise RuntimeError("signed generation plugins were not loaded at daemon startup")
            status, payload = request(base_url, "/api/v1/plugins/generation.wasm/operations/run", "POST", {})
            if status != 200 or payload != {"status": "completed"}:
                raise RuntimeError(f"signed WASM plugin invocation failed: HTTP {status}, {payload}")
            for plugin_id in ("generation.wasm", "generation.native"):
                status, _ = request(base_url, f"/api/v1/plugins/{plugin_id}/enabled", "PUT", {"enabled": False})
                if status != 200:
                    raise RuntimeError(f"could not disable signed plugin {plugin_id}: HTTP {status}")
                state = external_plugins(base_url).get(plugin_id, {})
                if state.get("enabled") or state.get("loaded"):
                    raise RuntimeError(f"disabled plugin {plugin_id} remained loaded")
                status, _ = request(base_url, f"/api/v1/plugins/{plugin_id}/enabled", "PUT", {"enabled": True})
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
