#!/usr/bin/env python3
"""Disposable loopback fixture for the remote signed plugin-removal protocol E2E.

Run through plugins_generation_e2e.py with HOMEKHELPER_RUN_PLUGIN_REMOVAL_E2E=1,
inside a disposable Linux VM as root. The fixture creates only temporary files and
never contacts a service outside 127.0.0.1.
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.request
import uuid

MINIMAL_WASM = bytes.fromhex("0061736d01000000010401600000030201000707010372756e00000a040102000b")


def _openssl(*arguments: str) -> None:
    subprocess.run(["openssl", *arguments], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _bundle_digest(files: list[tuple[str, bytes]]) -> str:
    digest = hashlib.sha256()
    for path, contents in sorted(files, key=lambda entry: entry[0]):
        encoded_path = path.encode()
        digest.update(len(encoded_path).to_bytes(8, "big"))
        digest.update(encoded_path)
        digest.update(len(contents).to_bytes(8, "big"))
        digest.update(contents)
    return digest.hexdigest()


def _builder_attestation(
    openssl_key: Path, files: list[tuple[str, bytes]], generation_id: str,
    target_os: str, target_arch: str,
) -> tuple[dict[str, object], str, str]:
    generation = json.loads(next(contents for path, contents in files if path == "generation.json"))
    toolchain_path = Path(__file__).resolve().parents[1] / "rust-toolchain.toml"
    toolchain_config = " ".join(toolchain_path.read_text().split())
    channel = next(
        line.split("=", 1)[1].strip().strip('"')
        for line in toolchain_path.read_text().splitlines()
        if line.strip().startswith("channel")
    )
    attestation = {
        "format_version": 2,
        "source_digest": generation["source_digest"],
        "inputs": {
            "cargo_lock_sha256": hashlib.sha256(
                (Path(__file__).resolve().parents[1] / "Cargo.lock").read_bytes()
            ).hexdigest(),
            "rust_toolchain_sha256": hashlib.sha256(toolchain_path.read_bytes()).hexdigest(),
            "builder_host": platform.machine(),
            "build_profile": "release",
            "corec_sha256": hashlib.sha256(
                Path(
                    os.environ.get(
                        "HOMEKHELPER_E2E_COREC",
                        Path(__file__).resolve().parents[1] / "target/debug/corec",
                    )
                ).read_bytes()
            ).hexdigest(),
        },
        "toolchain": {
            "rust_toolchain": toolchain_config,
            "rustc": f"rustc {channel} (fixture)",
            "cargo": f"cargo {channel} (fixture)",
        },
        "target_os": target_os,
        "target_arch": target_arch,
        "generation_id": generation_id,
        "output_sha256": {
            path: hashlib.sha256(contents).hexdigest()
            for path, contents in sorted(files, key=lambda entry: entry[0])
        },
    }
    encoded = json.dumps(attestation, separators=(",", ":"), ensure_ascii=False).encode()
    signature = _sign_bytes(openssl_key, encoded).hex()
    return attestation, signature, hashlib.sha256(encoded).hexdigest()


def _sign_bytes(openssl_key: Path, contents: bytes) -> bytes:
    with tempfile.TemporaryDirectory(prefix="hkh-builder-sign-") as signing_temp:
        signing_root = Path(signing_temp)
        message_path = signing_root / "message.bin"
        signature_path = signing_root / "signature.bin"
        message_path.write_bytes(contents)
        _openssl(
            "pkeyutl", "-sign", "-rawin", "-inkey", str(openssl_key),
            "-in", str(message_path), "-out", str(signature_path),
        )
        return signature_path.read_bytes()


def _signed_plugin_only_generation(source: Path, destination_root: Path, openssl_key: Path) -> tuple[str, Path]:
    source_manifest = json.loads((source / "generation.json").read_text())
    plugin_paths = [
        path for path in sorted(source_manifest["payload_sha256"])
        if Path(path).parent == Path("plugins") and path.endswith(".json")
    ]
    selected_paths = set(plugin_paths)
    for plugin_path in plugin_paths:
        plugin_manifest = json.loads((source / plugin_path).read_text())
        selected_paths.add(plugin_manifest["payload"])

    generation_id = str(uuid.uuid4())
    generation_directory = destination_root / generation_id
    generation_directory.mkdir(parents=True)
    payload_hashes: dict[str, str] = {}
    for relative in sorted(selected_paths):
        contents = (source / relative).read_bytes()
        destination = generation_directory / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(contents)
        payload_hashes[relative] = hashlib.sha256(contents).hexdigest()
    unsigned = {
        "id": generation_id,
        "format_version": source_manifest["format_version"],
        "homekhelper_version": source_manifest["homekhelper_version"],
        "target_os": source_manifest["target_os"],
        "target_arch": source_manifest["target_arch"],
        "source_digest": source_manifest["source_digest"],
        "payload_sha256": dict(sorted(payload_hashes.items())),
        "signing_public_key": source_manifest["signing_public_key"],
    }
    signature = _sign_bytes(
        openssl_key, json.dumps(unsigned, separators=(",", ":"), ensure_ascii=False).encode()
    ).hex()
    (generation_directory / "generation.json").write_text(
        json.dumps({**unsigned, "signature": signature}, separators=(",", ":"))
    )
    destination_root.mkdir(parents=True, exist_ok=True)
    (destination_root / "trusted-generation-public-key").write_text(
        source_manifest["signing_public_key"] + "\n"
    )
    (destination_root / "current").write_text(generation_id + "\n")
    return generation_id, generation_directory


class _RemovalBuilder:
    def __init__(self, base_directory: Path, openssl_key: Path):
        self.base_directory = base_directory
        self.openssl_key = openssl_key
        self.requests: list[dict[str, object]] = []
        self.http_paths: list[str] = []
        self.connections: list[str] = []
        self.server_errors: list[str] = []
        self.removal_modes = ["wrong_operation", "tampered_bundle", "valid", "valid"]
        self.install_modes = ["valid", "valid", "valid", "reject"]
        self.lock = threading.Lock()

    def handle(self, request: dict[str, object]) -> tuple[int, dict[str, object]]:
        with self.lock:
            self.requests.append(request)
            if request.get("format_version") == 3:
                mode = self.install_modes.pop(0) if self.install_modes else "valid"
            elif request.get("format_version") == 4:
                mode = self.removal_modes.pop(0) if self.removal_modes else "valid"
            else:
                return 400, {"error": "unsupported builder protocol version"}
        if request.get("format_version") == 3:
            return self._build_install_or_update(request, mode)
        return self._build_removal(request, mode)

    def _base_manifest(self) -> dict[str, object]:
        return json.loads((self.base_directory / "generation.json").read_text())

    def _signed_candidate(self, plugin_id: str, version_requirement: str) -> tuple[str, list[tuple[str, bytes]]]:
        base = self._base_manifest()
        files: dict[str, bytes] = {}
        for path in sorted(self.base_directory.rglob("*")):
            if path.is_file() and not path.is_symlink() and path.name != "generation.json":
                files[path.relative_to(self.base_directory).as_posix()] = path.read_bytes()

        manifest_path: str | None = None
        plugin_manifest: dict[str, object] | None = None
        for path, contents in list(files.items()):
            if Path(path).parent != Path("plugins") or not path.endswith(".json"):
                continue
            candidate = json.loads(contents)
            if candidate.get("id") == plugin_id:
                manifest_path = path
                plugin_manifest = candidate
                break

        requested_version = "2.0.0" if version_requirement.startswith("^2") else "1.0.0"
        if plugin_manifest is None:
            payload_path = f"plugins/payloads/{plugin_id}.wasm"
            manifest_path = f"plugins/{plugin_id}.json"
            plugin_manifest = {
                "format_version": 1,
                "id": plugin_id,
                "name": "Generation Extra",
                "version": requested_version,
                "kind": "wasm",
                "payload": payload_path,
                "export": "run",
                "capabilities": [],
                "fuel": 10_000,
                "max_memory_bytes": 65_536,
            }
            files[payload_path] = MINIMAL_WASM
        else:
            plugin_manifest["version"] = requested_version
        assert manifest_path is not None
        files[manifest_path] = json.dumps(plugin_manifest, indent=2).encode()

        payload_hashes = {path: hashlib.sha256(contents).hexdigest() for path, contents in files.items()}
        generation_id = str(uuid.uuid4())
        unsigned = {
            "id": generation_id,
            "format_version": base["format_version"],
            "homekhelper_version": base["homekhelper_version"],
            "target_os": base["target_os"],
            "target_arch": base["target_arch"],
            "source_digest": base["source_digest"],
            "payload_sha256": dict(sorted(payload_hashes.items())),
            "signing_public_key": base["signing_public_key"],
        }
        signature = _sign_bytes(
            self.openssl_key,
            json.dumps(unsigned, separators=(",", ":"), ensure_ascii=False).encode(),
        ).hex()
        files["generation.json"] = json.dumps(
            {**unsigned, "signature": signature}, separators=(",", ":")
        ).encode()
        return generation_id, sorted(files.items())

    def _build_install_or_update(
        self, request: dict[str, object], mode: str
    ) -> tuple[int, dict[str, object]]:
        base = self._base_manifest()
        if (
            not isinstance(request.get("request_id"), str)
            or request.get("base_generation_id") != base["id"]
            or request.get("target_os") != "linux"
            or request.get("target_arch") != os.uname().machine
            or not isinstance(request.get("plugin_id"), str)
            or not isinstance(request.get("version_requirement"), str)
        ):
            return 400, {"error": "request did not bind the exact v3 build operation"}
        if mode == "reject":
            return 503, {"error": "fixture rejected this build request"}
        plugin_id = request["plugin_id"]
        requirement = request["version_requirement"]
        generation_id, files = self._signed_candidate(plugin_id, requirement)
        digest = _bundle_digest(files)
        attestation, attestation_signature, attestation_sha256 = _builder_attestation(
            self.openssl_key, files, generation_id, str(request["target_os"]),
            str(request["target_arch"]),
        )
        unsigned = {
            "format_version": 3,
            "request_id": request["request_id"],
            "plugin_id": plugin_id,
            "version_requirement": requirement,
            "base_generation_id": base["id"],
            "target_os": request["target_os"],
            "target_arch": request["target_arch"],
            "generation_id": generation_id,
            "artifact_sha256": digest,
            "attestation_sha256": attestation_sha256,
        }
        signature = _sign_bytes(
            self.openssl_key,
            json.dumps(unsigned, separators=(",", ":"), ensure_ascii=False).encode(),
        ).hex()
        return 200, {
            **unsigned,
            "attestation": attestation,
            "attestation_signature": attestation_signature,
            "files": [
                {"path": path, "data_base64": base64.b64encode(contents).decode("ascii")}
                for path, contents in files
            ],
            "signature": signature,
        }

    def _build_removal(
        self, request: dict[str, object], mode: str
    ) -> tuple[int, dict[str, object]]:
        base = self._base_manifest()
        if (
            request.get("format_version") != 4
            or request.get("operation") != "remove_plugin"
            or request.get("plugin_id") != "generation.wasm"
            or request.get("base_generation_id") != base["id"]
            or not isinstance(request.get("request_id"), str)
            or request.get("target_os") != "linux"
            or request.get("target_arch") != os.uname().machine
        ):
            return 400, {"error": "request did not bind the exact v4 removal operation"}

        plugin_manifest_path = None
        plugin_payload_path = None
        for path in sorted(base["payload_sha256"]):
            if Path(path).parent != Path("plugins") or not path.endswith(".json"):
                continue
            candidate = json.loads((self.base_directory / path).read_text())
            if candidate.get("id") == request["plugin_id"]:
                plugin_manifest_path = path
                plugin_payload_path = candidate["payload"]
                break
        if not plugin_manifest_path or not plugin_payload_path:
            return 500, {"error": "fixture plugin was absent from the active generation"}

        payload_hashes = dict(base["payload_sha256"])
        if plugin_manifest_path not in payload_hashes or plugin_payload_path not in payload_hashes:
            return 500, {"error": "fixture removal paths were not signed payloads"}
        del payload_hashes[plugin_manifest_path]
        del payload_hashes[plugin_payload_path]

        generation_id = str(uuid.uuid4())
        unsigned = {
            "id": generation_id,
            "format_version": base["format_version"],
            "homekhelper_version": base["homekhelper_version"],
            "target_os": base["target_os"],
            "target_arch": base["target_arch"],
            "source_digest": base["source_digest"],
            "payload_sha256": dict(sorted(payload_hashes.items())),
            "signing_public_key": base["signing_public_key"],
        }
        unsigned_bytes = json.dumps(unsigned, separators=(",", ":"), ensure_ascii=False).encode()
        signature = _sign_bytes(self.openssl_key, unsigned_bytes).hex()

        files: list[tuple[str, bytes]] = []
        for path in sorted(self.base_directory.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            relative = path.relative_to(self.base_directory).as_posix()
            if relative in (plugin_manifest_path, plugin_payload_path, "generation.json"):
                continue
            files.append((relative, path.read_bytes()))
        generated_manifest = {**unsigned, "signature": signature}
        files.append(("generation.json", json.dumps(generated_manifest, separators=(",", ":")).encode()))

        operation = "install_plugin" if mode == "wrong_operation" else "remove_plugin"
        digest = _bundle_digest(files)
        attestation, attestation_signature, attestation_sha256 = _builder_attestation(
            self.openssl_key, files, generation_id, str(request["target_os"]),
            str(request["target_arch"]),
        )
        response_unsigned = {
            "format_version": 4,
            "operation": operation,
            "request_id": request["request_id"],
            "plugin_id": request["plugin_id"],
            "base_generation_id": request["base_generation_id"],
            "target_os": request["target_os"],
            "target_arch": request["target_arch"],
            "generation_id": generation_id,
            "artifact_sha256": digest,
            "attestation_sha256": attestation_sha256,
        }
        response_unsigned_bytes = json.dumps(
            response_unsigned, separators=(",", ":"), ensure_ascii=False
        ).encode()
        response_signature = _sign_bytes(self.openssl_key, response_unsigned_bytes).hex()

        encoded_files = [
            {"path": path, "data_base64": base64.b64encode(contents).decode("ascii")}
            for path, contents in files
        ]
        if mode == "tampered_bundle":
            target = next(index for index, entry in enumerate(encoded_files) if entry["path"] != "generation.json")
            changed = bytearray(base64.b64decode(encoded_files[target]["data_base64"]))
            changed[0] ^= 1
            encoded_files[target]["data_base64"] = base64.b64encode(changed).decode("ascii")
        return 200, {
            **response_unsigned,
            "attestation": attestation,
            "attestation_signature": attestation_signature,
            "files": encoded_files,
            "signature": response_signature,
        }


class _BuilderHandler(http.server.BaseHTTPRequestHandler):
    fixture: _RemovalBuilder

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        self.send_error(400, "fixture accepts only POST requests")

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
        self.fixture.http_paths.append(self.path)
        if self.path != "/api/v1/plugins/build":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("content-length", "0"))
            if length <= 0 or length > 90 * 1024 * 1024:
                raise ValueError("invalid request size")
            body = json.loads(self.rfile.read(length))
            status, payload = self.fixture.handle(body)
        except (ValueError, json.JSONDecodeError):
            status, payload = 400, {"error": "invalid request JSON"}
        encoded = json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, *_: object) -> None:
        pass


class _TrackingHttpsServer(http.server.ThreadingHTTPServer):
    fixture: _RemovalBuilder

    def get_request(self) -> tuple[socket.socket, object]:
        connection, address = super().get_request()
        self.fixture.connections.append(str(address))
        return connection, address

    def handle_error(self, request: socket.socket, client_address: object) -> None:
        del request
        self.fixture.server_errors.append(f"{client_address}: {traceback.format_exc()}")


class _FakePrivilegedHelper:
    """A test-only socket peer that acknowledges jobs and writes an intentionally mismatched receipt."""

    def __init__(self, socket_path: Path, result_directory: Path):
        self.socket_path = socket_path
        self.result_directory = result_directory
        self.jobs: list[str] = []
        self.stop_event = threading.Event()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(socket_path))
        self.listener.listen(4)
        self.listener.settimeout(0.2)
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> "_FakePrivilegedHelper":
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop_event.set()
        self.listener.close()
        self.thread.join(timeout=2)

    def _serve(self) -> None:
        while not self.stop_event.is_set():
            try:
                connection, _ = self.listener.accept()
            except (TimeoutError, OSError):
                continue
            with connection:
                raw = bytearray()
                while True:
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    raw.extend(chunk)
                    if len(raw) > 1024 * 1024:
                        break
                try:
                    request = json.loads(raw)
                    job_id = request["run_generation_job"]["job_id"]
                    uuid.UUID(job_id)
                    self.jobs.append(job_id)
                    receipt = {
                        "job_id": str(uuid.uuid4()),
                        "state": "completed",
                        "generation_id": self.fixture_generation_id,
                    }
                    (self.result_directory / f"{job_id}.json").write_text(json.dumps(receipt))
                    os.chmod(self.result_directory / f"{job_id}.json", 0o644)
                    response = {"generation_job_started": {"job_id": job_id}}
                except Exception:
                    response = {"rejected": {"message": "invalid E2E generation job"}}
                connection.sendall(json.dumps(response, separators=(",", ":")).encode())

    fixture_generation_id = str(uuid.uuid4())


def _api_request(opener: urllib.request.OpenerDirector, base: str, path: str,
                 method: str = "GET", payload: object | None = None,
                 headers: dict[str, str] | None = None, timeout: float = 15) -> tuple[int, object]:
    request_headers = {"content-type": "application/json", **(headers or {})}
    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(base + path, data=data, headers=request_headers, method=method)
    try:
        with opener.open(request, timeout=timeout) as response:
            contents = response.read()
            return response.status, json.loads(contents) if contents else None
    except urllib.error.HTTPError as error:
        contents = error.read()
        return error.code, json.loads(contents) if contents else None


def run_plugin_removal_e2e(daemon: Path, generation_root: Path, base_generation_id: str,
                           signing_key: Path, plugin_id: str,
                           protected_plugin_id: str) -> None:
    if os.name != "posix" or os.geteuid() != 0:
        raise SystemExit(
            "signed plugin-removal E2E requires root inside a disposable Linux test VM "
            "for the daemon's root-owned trust pin and worker receipt directory"
        )
    if shutil.which("openssl") is None:
        raise SystemExit("OpenSSL is required for the disposable Ed25519 HTTPS builder fixture")

    base_directory = generation_root / base_generation_id
    generation_manifest = json.loads((base_directory / "generation.json").read_text())
    root = Path(tempfile.mkdtemp(prefix="homekhelper-plugin-removal-e2e-"))
    os.chmod(root, 0o700)
    try:
        fixture_root = root / "fixture"
        fixture_root.mkdir()
        raw_key = signing_key.read_bytes()
        if len(raw_key) != 32:
            raise RuntimeError("E2E generation signing key is not a 32-byte Ed25519 seed")
        der_key = fixture_root / "builder-key.der"
        pem_key = fixture_root / "builder-key.pem"
        public_pin = fixture_root / "builder-public.pin"
        certificate = fixture_root / "builder-ca.pem"
        server_certificate = fixture_root / "builder-server.pem"
        der_key.write_bytes(bytes.fromhex("302e020100300506032b657004220420") + raw_key)
        _openssl("pkey", "-inform", "DER", "-in", str(der_key), "-out", str(pem_key))
        generation_root = root / "generations"
        base_generation_id, base_directory = _signed_plugin_only_generation(
            base_directory, generation_root, pem_key
        )
        (fixture_root / "builder-public.pin").write_text(generation_manifest["signing_public_key"] + "\n")
        # The daemon insists on a root-owned, non-group/world-writable pin.
        os.chmod(public_pin, 0o644)
        certificate_key = fixture_root / "tls-key.pem"
        ca_key = fixture_root / "builder-ca-key.pem"
        csr_path = fixture_root / "builder-server.csr"
        extensions = fixture_root / "builder-server.ext"
        _openssl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key),
            "-out", str(certificate), "-days", "2", "-subj", "/CN=HomeKhelper E2E CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )
        _openssl(
            "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(certificate_key),
            "-out", str(csr_path), "-subj", "/CN=127.0.0.1",
        )
        extensions.write_text(
            "subjectAltName=IP:127.0.0.1\n"
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
        )
        _openssl(
            "x509", "-req", "-in", str(csr_path), "-CA", str(certificate), "-CAkey", str(ca_key),
            "-CAcreateserial", "-out", str(server_certificate), "-days", "1", "-sha256",
            "-extfile", str(extensions),
        )

        reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
        reservation.close()
        fixture = _RemovalBuilder(base_directory, pem_key)
        handler = type("RemovalBuilderHandler", (_BuilderHandler,), {"fixture": fixture})
        https_server = _TrackingHttpsServer(("127.0.0.1", port), handler)
        https_server.fixture = fixture
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(server_certificate, certificate_key)
        https_server.socket = context.wrap_socket(https_server.socket, server_side=True)
        server_thread = threading.Thread(target=https_server.serve_forever, daemon=True)
        server_thread.start()

        # Prove the self-signed TLS root, loopback route and POST handler work before involving
        # the daemon's separately configured reqwest client. A deliberately invalid v3 body must
        # be rejected by this fixture with HTTP 400.
        builder_url = f"https://127.0.0.1:{port}/api/v1/plugins/build"
        probe_opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(certificate)))
        )
        probe = urllib.request.Request(
            builder_url, headers={"content-type": "application/json"}, method="GET"
        )
        try:
            probe_opener.open(probe, timeout=3)
            raise RuntimeError("invalid fixture probe unexpectedly succeeded")
        except urllib.error.HTTPError as error:
            if error.code != 400:
                raise RuntimeError(f"builder fixture probe returned HTTP {error.code}") from error
        except urllib.error.URLError as error:
            raise RuntimeError(f"loopback HTTPS builder fixture is unreachable: {error}") from error

        result_directory = root / "build-results"
        result_directory.mkdir(mode=0o755)
        os.chmod(result_directory, 0o755)
        helper_socket = root / "privileged.sock"
        helper = _FakePrivilegedHelper(helper_socket, result_directory)
        helper.__enter__()
        daemon_port_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        daemon_port_socket.bind(("127.0.0.1", 0))
        daemon_port = daemon_port_socket.getsockname()[1]
        daemon_port_socket.close()
        state_path = root / "state.db"
        environment = {
            key: value for key, value in os.environ.items()
            if not key.startswith("HOMEKHELPER_")
        }
        environment.update({
            "HOMEKHELPER_LISTEN": f"127.0.0.1:{daemon_port}",
            "HOMEKHELPER_STATE_PATH": str(state_path),
            "HOMEKHELPER_GENERATION_ROOT": str(generation_root),
            "HOMEKHELPER_MANAGED_SHARE_ROOT": str(root / "shares"),
            "HOMEKHELPER_PRIVILEGED_SOCKET": str(helper_socket),
            "HOMEKHELPER_BUILD_RESULTS": str(result_directory),
            "HOMEKHELPER_PLUGIN_BUILDER_URL": builder_url,
            "HOMEKHELPER_PLUGIN_BUILDER_PUBLIC_KEY": str(public_pin),
            "HOMEKHELPER_PLUGIN_BUILDER_CA_CERTIFICATE": str(certificate),
            "RUST_LOG": "debug",
        })
        daemon_process = subprocess.Popen(
            [str(daemon)], env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(certificate))),
        )
        api_url = f"http://127.0.0.1:{daemon_port}"
        csrf = ""

        def wait_for_daemon(process: subprocess.Popen[bytes]) -> None:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError("removal E2E daemon exited before becoming healthy")
                try:
                    status, _ = _api_request(opener, api_url, "/api/v1/health")
                    if status == 200:
                        return
                except OSError:
                    pass
                time.sleep(0.1)
            raise RuntimeError("removal E2E daemon did not become healthy")

        def stop_daemon(process: subprocess.Popen[bytes]) -> None:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            diagnostics = (
                process.stdout.read().decode(errors="replace")
                + process.stderr.read().decode(errors="replace")
            )
            if process.returncode not in (0, -15):
                raise RuntimeError(f"removal E2E daemon exited unexpectedly: {diagnostics[-3000:]}")
            if diagnostics:
                print("removal E2E daemon diagnostics:\n" + diagnostics[-3000:])

        def restart_daemon() -> None:
            nonlocal daemon_process
            stop_daemon(daemon_process)
            daemon_process = subprocess.Popen(
                [str(daemon)], env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            wait_for_daemon(daemon_process)

        try:
            wait_for_daemon(daemon_process)

            account = {"username": "removal-admin", "display_name": "Removal E2E", "password": "temporary-E2E-password"}
            status, _ = _api_request(opener, api_url, "/api/v1/auth/bootstrap", "POST", account)
            if status != 201:
                raise RuntimeError(f"removal E2E admin bootstrap failed: HTTP {status}")
            status, session = _api_request(
                opener, api_url, "/api/v1/auth/login", "POST",
                {"username": account["username"], "password": account["password"]},
            )
            if status != 200 or not isinstance(session, dict) or not session.get("csrf_token"):
                raise RuntimeError(f"removal E2E admin login failed: HTTP {status}")
            csrf = session["csrf_token"]
            headers = {"x-csrf-token": csrf}

            def remove(target_plugin: str) -> tuple[int, object]:
                return _api_request(
                    opener, api_url, "/api/v1/generations/plugins/remove", "POST",
                    {"job_id": str(uuid.uuid4()), "plugin_id": target_plugin,
                     "confirmation": f"REMOVE PLUGIN {target_plugin}"}, headers,
                )

            status, _ = remove(protected_plugin_id)
            if status != 409 or fixture.requests:
                raise RuntimeError("dependency-protected plugin removal reached the builder")

            status, response_payload = remove(plugin_id)
            if status != 502 or len(fixture.requests) != 1:
                raise RuntimeError(
                    "wrong-operation removal response was not rejected: "
                    f"HTTP {status}, payload={response_payload}, "
                    f"builder requests={len(fixture.requests)}, HTTP paths={fixture.http_paths}, "
                    f"TLS connections={fixture.connections}, server errors={fixture.server_errors}"
                )
            if (generation_root / "current").read_text().strip() != base_generation_id:
                raise RuntimeError("rejected removal changed the active generation pointer")

            status, _ = remove(plugin_id)
            if status != 502 or len(fixture.requests) != 2:
                raise RuntimeError(f"altered builder bundle was not rejected: HTTP {status}")
            if (generation_root / "current").read_text().strip() != base_generation_id:
                raise RuntimeError("tampered removal bundle changed the active generation pointer")

            status, job = remove(plugin_id)
            if status != 200 or not isinstance(job, dict) or job.get("state") != "installing":
                raise RuntimeError(f"valid signed removal was not staged and handed to the helper: HTTP {status}, {job}")
            if len(fixture.requests) != 3 or len(helper.jobs) != 1:
                raise RuntimeError("accepted signed removal did not reach the fixed helper handoff")
            if any(request.get("format_version") != 4 or request.get("operation") != "remove_plugin"
                   or request.get("base_generation_id") != base_generation_id
                   for request in fixture.requests):
                raise RuntimeError("builder requests did not bind v4 operation and exact base generation")

            status, jobs = _api_request(opener, api_url, "/api/v1/generations/jobs", headers=headers)
            if status != 200 or not isinstance(jobs, list):
                raise RuntimeError("could not inspect removal job after the helper handoff")
            accepted = next((entry for entry in jobs if entry.get("id") == job["id"]), None)
            if accepted is None or accepted.get("state") == "completed":
                raise RuntimeError("mismatched privileged-worker receipt was accepted as completion")
            if (generation_root / "current").read_text().strip() != base_generation_id:
                raise RuntimeError("the fake helper unexpectedly changed the active generation")
            print(
                "PASS: plugin removal E2E v4 request binding, signed attestation/artifact acceptance, "
                "wrong-operation/bundle rejection, dependency guard and mismatched receipt rejection"
            )
            from plugin_lifecycle_browser_e2e import run_plugin_lifecycle_browser_e2e

            run_plugin_lifecycle_browser_e2e(
                api_url,
                account["username"],
                account["password"],
                root / "chromium-profile",
                restart_daemon,
            )
            if len(fixture.requests) != 8 or len(helper.jobs) != 5:
                raise RuntimeError(
                    "browser lifecycle flow did not issue four build requests and one removal "
                    f"handoff; requests={len(fixture.requests)}, helper jobs={len(helper.jobs)}"
                )
            if (generation_root / "current").read_text().strip() != base_generation_id:
                raise RuntimeError("browser lifecycle test activated a generation")
        finally:
            stop_daemon(daemon_process)
            helper.__exit__()
            https_server.shutdown()
            https_server.server_close()
            server_thread.join(timeout=2)
    finally:
        if root.exists() and root.parent == Path(tempfile.gettempdir()):
            shutil.rmtree(root)
