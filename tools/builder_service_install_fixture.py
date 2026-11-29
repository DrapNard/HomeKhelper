#!/usr/bin/env python3
"""Loopback E2E from the plugin-install API to the real corec builder service.

This fixture is imported by the root-only disposable-VM plugin lifecycle test. Both the builder
API and registry use HTTPS with a temporary, explicitly pinned test CA; the corec service itself
remains plain HTTP on loopback behind the fixture's TLS proxy.
"""

from __future__ import annotations

import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid

MINIMAL_WASM = bytes.fromhex("0061736d01000000010401600000030201000707010372756e00000a040102000b")


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _run(*command: str, cwd: Path | None = None) -> str:
    result = subprocess.run(
        command,
        cwd=cwd,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if result.returncode != 0:
        rendered_command = " ".join(command)
        stdout = result.stdout.strip() or "<empty>"
        stderr = result.stderr.strip() or "<empty>"
        raise RuntimeError(
            f"command exited {result.returncode}: {rendered_command}\n"
            f"stdout:\n{stdout}\nstderr:\n{stderr}"
        )
    return result.stdout.strip()


class _LoopbackServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _RegistryHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args: object, **kwargs: object):
        super().__init__(*args, directory=self.directory, **kwargs)

    def log_message(self, *_: object) -> None:
        pass


class _BuilderProxyHandler(http.server.BaseHTTPRequestHandler):
    upstream_port: int
    requests: list[dict[str, object]]
    responses: list[bytes]

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
        if self.path != "/api/v1/plugins/build":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("content-length", "0"))
            if length <= 0 or length > 16 * 1024:
                raise ValueError("invalid builder request length")
            body = self.rfile.read(length)
            request = json.loads(body)
            if not isinstance(request, dict):
                raise ValueError("builder request must be a JSON object")
            self.server.requests.append(request)  # type: ignore[attr-defined]
            headers = {
                "content-type": self.headers.get("content-type", "application/json"),
                "authorization": self.headers.get("authorization", ""),
                "content-length": str(len(body)),
            }
            upstream = http.client.HTTPConnection("127.0.0.1", self.upstream_port, timeout=180)
            upstream.request("POST", self.path, body=body, headers=headers)
            response = upstream.getresponse()
            payload = response.read()
            status = response.status
            content_type = response.getheader("content-type", "application/json")
            upstream.close()
            self.server.responses.append(payload)  # type: ignore[attr-defined]
            self.send_response(status)
            self.send_header("content-type", content_type)
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            payload = json.dumps({"error": str(error)}).encode()
            self.send_response(502)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    def log_message(self, *_: object) -> None:
        pass


def _wait_health(
    url: str,
    process: subprocess.Popen[bytes],
    expected_status: str = "ready",
    timeout: float = 20,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise RuntimeError(
                "builder or daemon exited before health: "
                + stdout.decode(errors="replace")[-2000:]
                + stderr.decode(errors="replace")[-4000:]
            )
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                value = json.loads(response.read())
            if value.get("status") == expected_status:
                return
        except (OSError, urllib.error.URLError, ValueError):
            time.sleep(0.1)
    raise RuntimeError(f"service did not become ready: {url}")


def _stop(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def run_builder_service_install_e2e(
    *,
    corec: Path,
    daemon: Path,
    root: Path,
    ca_certificate: Path,
    server_certificate: Path,
    server_key: Path,
) -> None:
    """Submit one real API install through corec builder-service, then verify the staged bundle."""

    if os.name != "posix" or os.geteuid() != 0:
        raise RuntimeError("real corec builder-service E2E requires root inside the disposable Linux VM")
    project_root = Path(__file__).resolve().parents[1]
    service_process: subprocess.Popen[bytes] | None = None
    daemon_process: subprocess.Popen[bytes] | None = None
    registry_server: _LoopbackServer | None = None
    proxy_server: _LoopbackServer | None = None
    server_threads: list[threading.Thread] = []
    helper = None
    try:
        install_root = root / "real-builder-install"
        install_root.mkdir(mode=0o700)
        source = install_root / "source"
        source.mkdir()
        payload_path = source / "builder-install.wasm"
        payload_path.write_bytes(MINIMAL_WASM)
        manifest_path = source / "plugin.json"
        manifest_path.write_text(
            json.dumps(
                {
                    "format_version": 1,
                    "plugin_api_version": 1,
                    "id": "builder.install",
                    "name": "Builder Install E2E",
                    "version": "1.0.0",
                    "kind": "wasm",
                    "payload": payload_path.name,
                    "export": "run",
                    "capabilities": [],
                    "fuel": 10_000,
                    "max_memory_bytes": 65_536,
                }
            )
        )

        generation_key = install_root / "generation.key"
        generation = install_root / "base-generation"
        generation_root = install_root / "generations"
        generation_root.mkdir(mode=0o755)
        generation_public = install_root / "generation.pub"
        registry_private = install_root / "registry.key"
        registry_public = install_root / "registry.pub"
        response_private = install_root / "response.key"
        response_public = install_root / "response.pub"
        _run(str(corec), "builder-keygen", "--private-key", str(registry_private),
             "--public-key", str(registry_public))
        _run(str(corec), "builder-keygen", "--private-key", str(response_private),
             "--public-key", str(response_public))
        generation_key.write_bytes(secrets.token_bytes(32))
        os.chmod(generation_key, 0o600)
        _run(
            str(corec), "build", "--output", str(generation), "--daemon", str(daemon),
            "--signing-key", str(generation_key), "--reproducible", cwd=project_root,
        )
        generation_manifest = json.loads((generation / "generation.json").read_text())
        generation_public.write_text(generation_manifest["signing_public_key"] + "\n")
        _run(str(corec), "install", str(generation), "--root", str(generation_root),
             "--trusted-public-key", str(generation_public))
        activation_environment = {**os.environ, "HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH": "1"}
        subprocess.run(
            [str(corec), "activate", str(generation_manifest["id"]), "--root", str(generation_root),
             "--unsafe-pointer-switch"],
            check=True,
            env=activation_environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        registry = install_root / "registry"
        _run(str(corec), "registry-publish", "--plugin", str(manifest_path),
             "--signing-key", str(registry_private), "--expires-in-secs", "86400",
             "--output", str(registry))
        registry_handler = type(
            "BuilderRegistryHandler",
            (_RegistryHandler,),
            {"directory": str(registry)},
        )
        registry_server = _LoopbackServer(("127.0.0.1", 0), registry_handler)
        registry_port = registry_server.server_address[1]
        registry_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        registry_context.load_cert_chain(server_certificate, server_key)
        registry_server.socket = registry_context.wrap_socket(registry_server.socket, server_side=True)
        registry_thread = threading.Thread(target=registry_server.serve_forever, daemon=True)
        registry_thread.start()
        server_threads.append(registry_thread)

        base_cache = install_root / "base-cache"
        state_directory = install_root / "builder-state"
        base_cache.mkdir(mode=0o700)
        state_directory.mkdir(mode=0o700)
        token = secrets.token_urlsafe(32)
        token_file = install_root / "builder.token"
        token_file.write_text(token + "\n")
        os.chmod(token_file, 0o600)
        _run(str(corec), "builder-import-base", str(generation), "--base-cache", str(base_cache),
             "--trusted-public-key", str(generation_public))
        builder_port = _free_loopback_port()
        registry_url = f"https://127.0.0.1:{registry_port}/index.json"
        service_environment = {
            key: value for key, value in os.environ.items()
            if not key.startswith("HOMEKHELPER_")
        }
        service_process = subprocess.Popen(
            [
                str(corec), "builder-serve", "--bind", f"127.0.0.1:{builder_port}",
                "--base-cache", str(base_cache), "--state-directory", str(state_directory),
                "--auth-token-file", str(token_file), "--bootstrap-base-generation-id",
                str(generation_manifest["id"]), "--registry-url", registry_url,
                "--registry-ca-certificate", str(ca_certificate),
                "--registry-public-key", str(registry_public), "--generation-signing-key",
                str(generation_key), "--response-signing-key", str(response_private),
            ],
            env=service_environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        _wait_health(f"http://127.0.0.1:{builder_port}/healthz", service_process)

        proxy_handler = type(
            "BuilderHttpsProxyHandler",
            (_BuilderProxyHandler,),
            {"upstream_port": builder_port, "requests": [], "responses": []},
        )
        proxy_server = _LoopbackServer(("127.0.0.1", 0), proxy_handler)
        proxy_server.requests = []  # type: ignore[attr-defined]
        proxy_server.responses = []  # type: ignore[attr-defined]
        proxy_port = proxy_server.server_address[1]
        proxy_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        proxy_context.load_cert_chain(server_certificate, server_key)
        proxy_server.socket = proxy_context.wrap_socket(proxy_server.socket, server_side=True)
        proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)
        proxy_thread.start()
        server_threads.append(proxy_thread)

        from plugin_removal_builder_fixture import _FakePrivilegedHelper, _api_request

        daemon_state = install_root / "daemon-state"
        daemon_state.mkdir(mode=0o700)
        helper_results = install_root / "build-results"
        helper_results.mkdir(mode=0o755)
        helper_socket = install_root / "privileged.sock"
        helper = _FakePrivilegedHelper(helper_socket, helper_results)
        helper.__enter__()
        daemon_port = _free_loopback_port()
        pin = install_root / "builder-response.pub"
        shutil.copyfile(response_public, pin)
        os.chmod(pin, 0o644)
        environment = {
            key: value for key, value in os.environ.items()
            if not key.startswith("HOMEKHELPER_")
        }
        environment.update({
            "HOMEKHELPER_LISTEN": f"127.0.0.1:{daemon_port}",
            "HOMEKHELPER_STATE_PATH": str(daemon_state / "homekhelper.db"),
            "HOMEKHELPER_GENERATION_ROOT": str(generation_root),
            "HOMEKHELPER_MANAGED_SHARE_ROOT": str(install_root / "shares"),
            "HOMEKHELPER_PRIVILEGED_SOCKET": str(helper_socket),
            "HOMEKHELPER_BUILD_RESULTS": str(helper_results),
            "HOMEKHELPER_PLUGIN_BUILDER_URL": f"https://127.0.0.1:{proxy_port}/api/v1/plugins/build",
            "HOMEKHELPER_PLUGIN_BUILDER_PUBLIC_KEY": str(pin),
            "HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE": str(token_file),
            "HOMEKHELPER_PLUGIN_BUILDER_CA_CERTIFICATE": str(ca_certificate),
            "RUST_LOG": "debug",
        })
        daemon_process = subprocess.Popen(
            [str(daemon)], env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca_certificate))),
        )
        api_url = f"http://127.0.0.1:{daemon_port}"
        _wait_health(api_url + "/api/v1/health", daemon_process, expected_status="ok")
        password = secrets.token_urlsafe(24)
        account = {"username": "builder-e2e-admin", "display_name": "Builder E2E", "password": password}
        status, _ = _api_request(opener, api_url, "/api/v1/auth/bootstrap", "POST", account)
        if status != 201:
            raise RuntimeError(f"builder install E2E bootstrap failed: HTTP {status}")
        status, session = _api_request(
            opener, api_url, "/api/v1/auth/login", "POST",
            {"username": account["username"], "password": password},
        )
        if status != 200 or not isinstance(session, dict) or not session.get("csrf_token"):
            raise RuntimeError(f"builder install E2E login failed: HTTP {status}")

        job_id = str(uuid.uuid4())
        request = {
            "job_id": job_id,
            "plugin_id": "builder.install",
            "version_requirement": "^1.0.0",
        }
        status, job = _api_request(
            opener, api_url, "/api/v1/generations/plugins/install", "POST", request,
            {"x-csrf-token": session["csrf_token"]}, timeout=240,
        )
        if status != 200 or not isinstance(job, dict) or job.get("state") != "installing":
            builder_responses = proxy_server.responses  # type: ignore[attr-defined]
            builder_response = builder_responses[-1][:2000].decode(errors="replace") if builder_responses else "<none>"
            _stop(service_process)
            builder_stdout, builder_stderr = service_process.communicate() if service_process else (b"", b"")
            raise RuntimeError(
                f"real builder plugin install did not reach helper: HTTP {status}, {job}; "
                f"builder HTTP response: {builder_response}; "
                f"builder stdout: {builder_stdout.decode(errors='replace')[-4000:] or '<empty>'}; "
                f"builder stderr: {builder_stderr.decode(errors='replace')[-8000:] or '<empty>'}"
            )
        captured = proxy_server.requests  # type: ignore[attr-defined]
        if len(captured) != 1:
            raise RuntimeError(f"expected one real corec build request, observed {len(captured)}")
        build_request = captured[0]
        if (
            build_request.get("format_version") != 3
            or build_request.get("request_id") != job_id
            or build_request.get("plugin_id") != "builder.install"
            or build_request.get("version_requirement") != "^1.0.0"
            or build_request.get("base_generation_id") != generation_manifest["id"]
            or build_request.get("target_os") != "linux"
        ):
            raise RuntimeError(f"builder request was not bound to the API install job: {build_request}")
        if len(helper.jobs) != 1 or helper.jobs[0] != job_id:
            raise RuntimeError("verified builder bundle was not handed to the privileged worker boundary")
        daemon_job_path = daemon_state / "build-inbox" / f"{job_id}.json"
        daemon_job = json.loads(daemon_job_path.read_text())
        if (
            daemon_job.get("activate") is not True
            or daemon_job.get("plugin_operation") != "install"
            or daemon_job.get("plugin_id") != "builder.install"
            or daemon_job.get("state") != "installing"
        ):
            raise RuntimeError(
                "plugin install did not enqueue the verified generation for activation: "
                f"{daemon_job}"
            )
        staged = daemon_state / "build-inbox" / job_id / "generation"
        verified = _run(str(corec), "verify", str(staged), "--trusted-public-key", str(generation_public))
        staged_manifest = json.loads((staged / "generation.json").read_text())
        plugin = json.loads((staged / "plugins/builder.install.json").read_text())
        if verified != f"verified {job['generation_id']}" or plugin["version"] != "1.0.0":
            raise RuntimeError("daemon did not stage the verified signed plugin generation")
        if not proxy_server.responses or not proxy_server.responses[0]:  # type: ignore[attr-defined]
            raise RuntimeError("corec builder-service returned no signed bundle")

        request_body = json.dumps(build_request, separators=(",", ":")).encode()
        replay = urllib.request.Request(
            f"https://127.0.0.1:{proxy_port}/api/v1/plugins/build",
            data=request_body,
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            method="POST",
        )
        tls_opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca_certificate)))
        )
        with tls_opener.open(replay, timeout=180) as response:
            replayed = response.read()
        if replayed != proxy_server.responses[0]:  # type: ignore[attr-defined]
            raise RuntimeError("corec builder-service did not return the identical cached response on replay")
        if staged_manifest["id"] != job["generation_id"]:
            raise RuntimeError("verified generation ID differs from the install job receipt")
        print(
            "PASS: daemon plugin install reached real corec builder-service over loopback HTTPS, "
            "used a signed registry, verified/staged the signed bundle, and replayed idempotently"
        )
    finally:
        _stop(daemon_process)
        if helper is not None:
            helper.__exit__(None, None, None)
        _stop(service_process)
        for server in (proxy_server, registry_server):
            if server is not None:
                server.shutdown()
                server.server_close()
        for thread in server_threads:
            thread.join(timeout=2)
