#!/usr/bin/env python3
"""Real Nodes HTTPS exchange through loopback SSH forwards, without changing live services.

Requires an existing disposable Debian VM and compiled daemon/homectl on codex-mac.
Temporary daemons have independent databases and bind only loopback. Credentials travel
through stdin into SecretStore. No host routes, interfaces, disks or services are changed.
"""

import argparse
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import shlex
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request


def serve(root, daemon):
    root = Path(root)
    environment = os.environ.copy()
    environment.update(
        HOMEKHELPER_LISTEN="127.0.0.1:19300",
        HOMEKHELPER_STATE_PATH=str(root / "state.db"),
        HOMEKHELPER_MANAGED_SHARE_ROOT=str(root / "shares"),
        HOMEKHELPER_NODES_ENABLED="true",
        HOMEKHELPER_NODES_TRANSPORT_CA_CERTIFICATE=str(root / "ca.pem"),
    )
    if sys.platform == "darwin":
        environment["HOMEKHELPER_SECRET_BACKEND"] = "encrypted-vault"
    # Do not inherit configuration for the installed production daemon.
    for name in list(environment):
        if name.startswith("HOMEKHELPER_") and name not in {
            "HOMEKHELPER_LISTEN", "HOMEKHELPER_STATE_PATH", "HOMEKHELPER_MANAGED_SHARE_ROOT",
            "HOMEKHELPER_NODES_ENABLED", "HOMEKHELPER_NODES_TRANSPORT_CA_CERTIFICATE",
            "HOMEKHELPER_SECRET_BACKEND",
        }:
            del environment[name]

    class Proxy(http.server.BaseHTTPRequestHandler):
        def forward(self):
            connection = http.client.HTTPConnection("127.0.0.1", 19300, timeout=20)
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            headers = dict(self.headers)
            headers.pop("Host", None)
            connection.request(self.command, self.path, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read()
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() not in {"transfer-encoding", "content-length", "connection"}:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            connection.close()

        do_GET = forward
        do_POST = forward

        def log_message(self, *_args):
            pass

    with (root / "daemon.log").open("wb") as log:
        child = subprocess.Popen([daemon], cwd=root, env=environment, stdout=log, stderr=log)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 19400), Proxy)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(root / "node.pem", root / "node.key")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            sys.stdin.buffer.read()  # SSH stdin EOF ends only this isolated fixture.
        finally:
            server.shutdown()
            child.terminate()
            child.wait(timeout=10)


class Node:
    def __init__(self, ssh, root, port):
        self.ssh, self.root = ssh, root
        self.url = f"http://127.0.0.1:{port}"
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        self.csrf = None

    def request(self, route, payload=None):
        headers = {"Content-Type": "application/json"}
        if self.csrf:
            headers["x-csrf-token"] = self.csrf
        data = None if payload is None else json.dumps(payload).encode()
        try:
            with self.opener.open(urllib.request.Request(self.url + route, data, headers), timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"{route}: HTTP {error.code}: {error.read().decode()}") from None

    def post(self, operation, payload):
        return self.request("/api/v1/plugins/nodes.core/operations/" + operation, payload)

    def secret(self, homectl, key, value):
        command = shlex.join([homectl, "secret", "put", "nodes.transport", key,
                              "--state-path", self.root + "/state.db"])
        if self.url.endswith(":19302"):
            command = "HOMEKHELPER_SECRET_BACKEND=encrypted-vault " + command
        subprocess.run(self.ssh + [command], input=value.encode(), check=True, stdout=subprocess.DEVNULL)


def run(args):
    vm_root = Path(args.vm_root)
    vm_ssh = ["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
              "-o", f"UserKnownHostsFile={vm_root / 'known_hosts'}", "-i", str(vm_root / "id_ed25519"),
              "-p", str(args.vm_port), "root@127.0.0.1"]
    mac_ssh = ["ssh", "-o", "BatchMode=yes", args.mac_host]
    run_id = secrets.token_hex(8)
    secret_key = "cross-" + run_id
    remote_roots = []
    processes = []
    with tempfile.TemporaryDirectory(prefix="hkh-cross-nodes-") as directory:
        directory = Path(directory)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-keyout", str(directory / "ca.key"), "-out", str(directory / "ca.pem"),
                        "-subj", "/CN=HomeKhelper cross platform test CA"], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(directory / "node.key"), "-out", str(directory / "node.csr"),
                        "-subj", "/CN=HomeKhelper cross platform test"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        (directory / "node.ext").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
        subprocess.run(["openssl", "x509", "-req", "-days", "1", "-in", str(directory / "node.csr"),
                        "-CA", str(directory / "ca.pem"), "-CAkey", str(directory / "ca.key"),
                        "-CAcreateserial", "-extfile", str(directory / "node.ext"),
                        "-out", str(directory / "node.pem")], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for ssh in (vm_ssh, mac_ssh):
                root = subprocess.check_output(ssh + ["mktemp -d /tmp/hkh-cross-nodes.XXXXXXXX"], text=True).strip()
                remote_roots.append((ssh, root))
                files = {"node.key": directory / "node.key", "node.pem": directory / "node.pem",
                         "ca.pem": directory / "ca.pem", "fixture.py": Path(__file__).resolve()}
                for name, path in files.items():
                    # SSH stdin writes only freshly allocated test fixture files.
                    subprocess.run(ssh + ["python3 -c " + shlex.quote(
                        "import pathlib,sys; pathlib.Path(sys.argv[1]).write_bytes(sys.stdin.buffer.read())")
                        + " " + shlex.quote(root + "/" + name)], input=path.read_bytes(), check=True)
                subprocess.run(ssh + ["chmod 600 " + shlex.quote(root + "/node.key")], check=True)

            # Each destination sees its peer at localhost:19500; peer TLS traverses two SSH
            # sessions. ExitOnForwardFailure prevents silently reusing a listener from another run.
            for ssh, local_api, local_tls, peer_tls in ((vm_ssh, 19301, 19401, 19402),
                                                      (mac_ssh, 19302, 19402, 19401)):
                processes.append(subprocess.Popen(ssh[:-1] + ["-N", "-o", "ExitOnForwardFailure=yes",
                    "-L", f"127.0.0.1:{local_api}:127.0.0.1:19300",
                    "-L", f"127.0.0.1:{local_tls}:127.0.0.1:19400",
                    "-R", f"127.0.0.1:19500:127.0.0.1:{peer_tls}", ssh[-1]], stdin=subprocess.PIPE))
            for (ssh, root), daemon in zip(remote_roots, (args.vm_daemon, args.mac_daemon)):
                processes.append(subprocess.Popen(ssh + [shlex.join(["python3", root + "/fixture.py",
                    "serve", root, daemon])], stdin=subprocess.PIPE))
            linux = Node(vm_ssh, remote_roots[0][1], 19301)
            mac = Node(mac_ssh, remote_roots[1][1], 19302)
            password = secrets.token_urlsafe(24)
            for node, platform in ((linux, "linux"), (mac, "macos")):
                for attempt in range(30):
                    if any(process.poll() is not None for process in processes):
                        raise RuntimeError("fixture or SSH forward exited unexpectedly")
                    try:
                        health = node.request("/api/v1/health")
                        assert health["status"] == "ok", health
                        break
                    except (urllib.error.URLError, ConnectionError):
                        time.sleep(1)
                else:
                    raise RuntimeError(f"{platform} fixture did not become healthy")
                node.request("/api/v1/auth/bootstrap", {"username": "cross-admin", "display_name": "Cross test",
                                                       "password": password})
                node.csrf = node.request("/api/v1/auth/login", {"username": "cross-admin", "password": password})["csrf_token"]
                node.post("configure", {"mode": "mesh", "local_node_id": platform, "master_node_id": None})
            linux.post("accept_enrollment", mac.post("create_enrollment_request", {}))
            mac.post("accept_enrollment", linux.post("create_enrollment_request", {}))
            linux.secret(args.vm_homectl, secret_key, mac.request("/api/v1/auth/tokens", {})["token"])
            mac.secret(args.mac_homectl, secret_key, linux.request("/api/v1/auth/tokens", {})["token"])
            for ssh, root in remote_roots:
                subprocess.run(ssh + [shlex.join(["curl", "--fail", "--silent", "--show-error",
                    "--max-time", "10", "--cacert", root + "/ca.pem",
                    "https://127.0.0.1:19500/api/v1/health"])], check=True, stdout=subprocess.DEVNULL)
            for node, peer in ((linux, "macos"), (mac, "linux")):
                node.post("configure_transport", {"node_id": peer, "endpoint": "https://127.0.0.1:19500/",
                                                   "credential_secret_key": secret_key})
                assert node.post("send_enrollment", {"node_id": peer})
            print("PASS: macOS/Linux mutual signed enrollment over verified HTTPS", flush=True)
            for primary, secondary, primary_id, secondary_id in ((linux, mac, "linux", "macos"),
                                                                (mac, linux, "macos", "linux")):
                primary.post("configure", {"mode": "master_slave", "local_node_id": primary_id,
                                           "master_node_id": primary_id})
                secondary.post("configure", {"mode": "master_slave", "local_node_id": secondary_id,
                                             "master_node_id": primary_id})
                rule = {"id": "cross-deny-" + primary_id, "priority": 100,
                        "subject": {"group": "cross-family"}, "resource": "app:cross-secret",
                        "action": "app.view", "effect": "deny"}
                primary.request("/api/v1/policy/rules", rule)
                result = primary.post("sync_policy_to_peer", {"node_id": secondary_id, "sequence": 1})
                assert result["authority_node_id"] == primary_id, result
                replicated = secondary.request("/api/v1/policy/rules")
                assert any(item["resource"] == rule["resource"] and item["effect"] == "deny"
                           for item in replicated), replicated
                primary.post("publish_endpoint_to_peer", {"node_id": secondary_id, "resource": "app:cross",
                    "endpoint": "https://127.0.0.1:19500/demo", "latency_millis": 7})
                assert secondary.post("select_endpoint", {"resource": "app:cross"})["node_id"] == primary_id
                secondary.post("report_endpoint_failure", {"node_id": primary_id, "resource": "app:cross"})
                assert secondary.post("select_endpoint", {"resource": "app:cross"}) is None
                print(f"PASS: {primary_id} primary -> {secondary_id} signed policy and endpoint withdrawal", flush=True)
        finally:
            for index in reversed(range(len(processes))):
                process = processes[index]
                if process.stdin:
                    process.stdin.close()
                if index < 2 and process.poll() is None:
                    process.terminate()
                if process.poll() is None:
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        process.wait(timeout=15)
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=10)
            for ssh, root in remote_roots:
                assert root.startswith("/tmp/hkh-cross-nodes.")
                subprocess.run(ssh + ["rm -rf -- " + shlex.quote(root)], check=True)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "serve":
        serve(sys.argv[2], sys.argv[3])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--vm-root", default="/tmp/homekhelper-linux-v0-20261003")
        parser.add_argument("--vm-port", type=int, default=2222)
        parser.add_argument("--mac-host", default="codex-mac")
        parser.add_argument("--vm-daemon", default="/usr/bin/homekhelperd")
        parser.add_argument("--vm-homectl", default="/usr/bin/homectl")
        parser.add_argument("--mac-daemon", default="/tmp/homekhelper-macos-deploy/target/release/homekhelperd")
        parser.add_argument("--mac-homectl", default="/tmp/homekhelper-macos-deploy/target/release/homectl")
        run(parser.parse_args())
