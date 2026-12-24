#!/usr/bin/env python3
"""Authentication and API smoke test against an isolated HomeKhelper daemon.

The daemon runs in a temporary directory. File transfer coverage writes only beneath that
temporary daemon's managed-files root; the script never invokes shares, mounts, the privileged
helper, or any physical storage operation.
"""
from __future__ import annotations

import base64
import http.cookiejar
import json
import os
from contextlib import contextmanager
from pathlib import Path
import signal
import socket
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target" / "debug" / "homekhelperd"
BASE_URL = ""
SERVER_PORT = 0


def reserve_loopback_port() -> int:
    """Return a currently free loopback port for this short-lived test daemon.

    The socket cannot remain bound while the daemon starts, so this does not eliminate the
    operating-system-level allocation race. It does prevent the suite from competing with a
    developer's normal HomeKhelper instance on the production default port, however.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def request(
    opener: urllib.request.OpenerDirector,
    path: str,
    payload: dict | None = None,
    csrf: str | None = None,
    method: str | None = None,
    extra_headers: dict[str, str] | None = None,
):
    headers = {}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode()
    if csrf:
        headers["X-CSRF-Token"] = csrf
    if extra_headers:
        headers.update(extra_headers)
    return opener.open(
        urllib.request.Request(f"{BASE_URL}{path}", data=data, headers=headers, method=method),
        timeout=2,
    )


def wait_for_health(process: subprocess.Popen[bytes], stderr) -> None:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        exit_code = process.poll()
        if exit_code is not None:
            stderr.seek(0)
            details = stderr.read().decode("utf-8", errors="replace").strip()
            suffix = f": {details}" if details else ""
            raise RuntimeError(f"daemon exited during startup with status {exit_code}{suffix}")
        try:
            with urllib.request.urlopen(f"{BASE_URL}/api/v1/health", timeout=0.2) as response:
                if response.status == 200:
                    return
        except urllib.error.URLError:
            time.sleep(0.02)
    raise RuntimeError("daemon did not become healthy")


@contextmanager
def isolated_daemon(state_dir: str, external_tls: bool = False):
    """Start the daemon and always require a clean SIGTERM shutdown."""
    with tempfile.TemporaryFile() as stderr:
        child_env = dict(os.environ)
        child_env.pop("HOMEKHELPER_EXTERNAL_FIREWALL", None)
        child_env.update(
            {
                "HOMEKHELPER_LISTEN": f"127.0.0.1:{SERVER_PORT}",
                "HOMEKHELPER_NODES_ENABLED": "true",
                "RUST_BACKTRACE": "0",
            }
        )
        if external_tls:
            child_env["HOMEKHELPER_EXTERNAL_TLS"] = "true"
        process = subprocess.Popen(
            [str(BINARY)],
            cwd=state_dir,
            stdout=subprocess.DEVNULL,
            stderr=stderr,
            env=child_env,
        )
        try:
            yield process, stderr
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    exit_code = process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
                    raise RuntimeError("daemon did not stop cleanly after SIGTERM")
                if exit_code != 0:
                    raise RuntimeError(f"daemon did not exit cleanly after SIGTERM: {exit_code}")


def expect_status(callback, expected: int) -> None:
    try:
        with callback() as response:
            actual = response.status
    except urllib.error.HTTPError as error:
        actual = error.code
    if actual != expected:
        raise RuntimeError(f"expected HTTP {expected}, received {actual}")


def expect_authenticated_websocket(cookies: http.cookiejar.CookieJar) -> None:
    cookie = "; ".join(f"{item.name}={item.value}" for item in cookies)
    if not cookie:
        raise RuntimeError("browser login did not store a session cookie")
    request_bytes = (
        "GET /api/v1/events HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{SERVER_PORT}\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: websocket\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        f"Origin: http://127.0.0.1:{SERVER_PORT}\r\n"
        f"Cookie: {cookie}\r\n"
        "\r\n"
    ).encode()
    with socket.create_connection(("127.0.0.1", SERVER_PORT), timeout=2) as connection:
        connection.sendall(request_bytes)
        response = connection.recv(4096).decode("iso-8859-1")
    if not response.startswith("HTTP/1.1 101 "):
        raise RuntimeError(f"authenticated WebSocket handshake failed: {response.splitlines()[0]}")


def run_cloudflare_dns_api_e2e() -> None:
    """Exercise Cloudflare configuration persistence without contacting Cloudflare."""
    global BASE_URL, SERVER_PORT
    SERVER_PORT = reserve_loopback_port()
    BASE_URL = f"http://127.0.0.1:{SERVER_PORT}"
    config = {
        "zone_id": "0123456789abcdef0123456789abcdef",
        "zone_name": "example.test",
        "token_secret_key": "isolated-test-token",
    }
    with tempfile.TemporaryDirectory(prefix="homekhelper-cloudflare-api-e2e-") as state_dir:
        cookies = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies))

        @contextmanager
        def healthy_daemon():
            with isolated_daemon(state_dir) as (process, stderr):
                wait_for_health(process, stderr)
                yield

        def bootstrap_or_login():
            with request(opener, "/api/v1/auth/status") as response:
                has_users = json.load(response).get("has_users")
            if has_users is False:
                expect_status(
                    lambda: request(
                        opener,
                        "/api/v1/auth/bootstrap",
                        {
                            "username": "dns-e2e-admin",
                            "display_name": "DNS E2E Administrator",
                            "password": "dns-e2e-password-is-long-enough",
                        },
                    ),
                    201,
                )
            with request(
                opener,
                "/api/v1/auth/login",
                {"username": "dns-e2e-admin", "password": "dns-e2e-password-is-long-enough"},
            ) as response:
                login = json.load(response)
            csrf = login.get("csrf_token")
            if not isinstance(csrf, str) or not csrf:
                raise RuntimeError("Cloudflare DNS API E2E could not establish an admin session")
            return csrf

        with healthy_daemon():
            csrf = bootstrap_or_login()
            with request(opener, "/api/v1/plugins") as response:
                plugins = json.load(response)
            if not any(plugin.get("id") == "dns.cloudflare" for plugin in plugins):
                raise RuntimeError("unconfigured Cloudflare provider is missing from the plugin registry")
            with request(opener, "/api/v1/plugins/dns.cloudflare/operations") as response:
                operations = json.load(response)
            descriptors = {operation.get("id"): operation for operation in operations}
            expected_operations = {"status", "configure", "test_connection", "disable", "apply"}
            if not expected_operations.issubset(descriptors):
                raise RuntimeError("Cloudflare DNS operations are incomplete in the API")
            configure_schema = descriptors["configure"].get("input_schema")
            if (
                not isinstance(configure_schema, dict)
                or configure_schema.get("additionalProperties") is not False
                or "api_token" in configure_schema.get("properties", {})
            ):
                raise RuntimeError("Cloudflare configuration API does not reject raw token fields")

            def invoke(operation: str, payload: dict):
                with request(
                    opener,
                    f"/api/v1/plugins/dns.cloudflare/operations/{operation}",
                    payload,
                    csrf,
                ) as response:
                    return json.load(response)

            if invoke("status", {}).get("configured") is not False:
                raise RuntimeError("new isolated Cloudflare provider was unexpectedly configured")
            configured = invoke("configure", config)
            if configured.get("configured") is not True:
                raise RuntimeError("Cloudflare configuration operation did not persist settings")
            raw_token_payload = dict(config, api_token="must-not-be-accepted")
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/plugins/dns.cloudflare/operations/configure",
                    raw_token_payload,
                    csrf,
                ),
                400,
            )
            status = invoke("status", {})
            if (
                status.get("configured") is not True
                or any(status.get(key) != value for key, value in config.items())
                or "api_token" in status
                or "token" in status
            ):
                raise RuntimeError(
                    "Cloudflare status did not safely report the saved reference-only configuration"
                )

        with healthy_daemon():
            csrf = bootstrap_or_login()
            with request(
                opener,
                "/api/v1/plugins/dns.cloudflare/operations/status",
                {},
                csrf,
            ) as response:
                status = json.load(response)
            if status.get("configured") is not True or any(
                status.get(key) != value for key, value in config.items()
            ):
                raise RuntimeError("Cloudflare configuration did not survive a daemon restart")
            with request(
                opener,
                "/api/v1/plugins/dns.cloudflare/operations/disable",
                {},
                csrf,
            ) as response:
                disabled = json.load(response)
            if disabled.get("disabled") is not True or disabled.get("removed_records") != 0:
                raise RuntimeError("Cloudflare disable did not safely remove the unused configuration")

        with healthy_daemon():
            csrf = bootstrap_or_login()
            with request(
                opener,
                "/api/v1/plugins/dns.cloudflare/operations/status",
                {},
                csrf,
            ) as response:
                status = json.load(response)
            if status != {"configured": False}:
                raise RuntimeError("Cloudflare disable state did not survive a daemon restart")


def main() -> int:
    global BASE_URL, SERVER_PORT
    sftp_plan_api_verified = False
    if not BINARY.exists():
        raise SystemExit(f"missing daemon binary: {BINARY}")
    SERVER_PORT = reserve_loopback_port()
    BASE_URL = f"http://127.0.0.1:{SERVER_PORT}"
    with tempfile.TemporaryDirectory(prefix="homekhelper-api-e2e-") as state_dir:
        with isolated_daemon(state_dir) as (process, stderr):
            wait_for_health(process, stderr)
            if os.name == "posix":
                database_path = Path(state_dir) / "homekhelper.db"
                database_mode = stat.S_IMODE(database_path.stat().st_mode)
                if database_mode & 0o077:
                    raise RuntimeError(f"state database has unsafe permissions: {database_mode:o}")
            cookies = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies))
            with request(opener, "/api/v1/auth/status") as response:
                if response.headers.get("Cache-Control") != "no-store":
                    raise RuntimeError("API response is cacheable")
                authentication = json.load(response)
                if authentication.get("has_users") is not False:
                    raise RuntimeError("new isolated daemon unexpectedly reports local users")
                if authentication.get("passkeys_configured") is not False:
                    raise RuntimeError("passkeys are unexpectedly enabled without relying-party configuration")
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/auth/login",
                    # The control-plane router deliberately permits a bounded 17 MiB body so
                    # generic, ACL-aware upload operations can carry a 12 MiB binary after
                    # base64 and JSON framing. Keep this request just beyond that documented
                    # ceiling; the former 1.5 MiB fixture was no longer oversized.
                    {"username": "oversized", "password": "x" * (18 * 1024 * 1024)},
                ),
                413,
            )
            with request(opener, "/") as response:
                csp = response.headers.get("Content-Security-Policy", "")
                if (
                    "default-src 'self'" not in csp
                    or "frame-ancestors 'self'" not in csp
                    or "frame-src http: https:" not in csp
                ):
                    raise RuntimeError("missing Content-Security-Policy header")
                if response.headers.get("X-Content-Type-Options") != "nosniff":
                    raise RuntimeError("missing X-Content-Type-Options: nosniff header")
                if response.headers.get("X-Frame-Options") != "SAMEORIGIN":
                    raise RuntimeError("missing X-Frame-Options: SAMEORIGIN header")
                if response.headers.get("Referrer-Policy") != "same-origin":
                    raise RuntimeError("missing Referrer-Policy: same-origin header")
                if response.headers.get("Permissions-Policy") != "camera=(), geolocation=(), microphone=()":
                    raise RuntimeError("missing restrictive Permissions-Policy header")
                if response.headers.get("Cache-Control") == "no-store":
                    raise RuntimeError("static web shell unexpectedly disables caching")
                if 'id="create-acl-rule-dialog"' not in response.read().decode():
                    raise RuntimeError("web shell is missing the ACL management dialog")
            shell_js_sources = []
            for js_path in (
                "/app.js",
                "/js/admin/acl.js",
                "/js/admin/directory-tables.js",
                "/js/admin/security.js",
                "/js/shell/auth.js",
                "/js/plugins/inventory.js",
                "/js/home/dashboard.js",
                "/js/backup/versions.js",
            ):
                with request(opener, js_path) as response:
                    shell_js_sources.append(response.read().decode())
            source = "\n".join(shell_js_sources)
            if "function renderAclRules" not in source:
                raise RuntimeError("web shell is missing ACL management behavior")
            if (
                "Group deleted" not in source
                or "deleteDirectoryRecordAndConfirm('group', group.name)" not in source
                or "User deleted" not in source
                or "deleteDirectoryRecordAndConfirm('user', user.username)" not in source
                or "async function deleteDirectoryRecordAndConfirm(kind, identifier)" not in source
                or "const collection = kind === 'user' ? 'users' : 'groups';" not in source
                or "`/api/v1/${collection}/${encodeURIComponent(identifier)}`" not in source
                or "method: 'DELETE'" not in source
            ):
                raise RuntimeError("web shell is missing directory deletion behavior")
            if "User disabled" not in source or "method: 'PATCH'" not in source:
                raise RuntimeError("web shell is missing user enablement behavior")
            if "function loadOidcProvider" not in source:
                raise RuntimeError("web shell is missing optional OIDC login behavior")
            if "function renderApiToken" not in source:
                raise RuntimeError("web shell is missing API token management behavior")
            if "function establishPasskeySession" not in source or "function registerPasskey" not in source:
                raise RuntimeError("web shell is missing optional passkey behavior")
            if 'b.innerHTML = `<span>◇</span><span>${item.title}</span>`' in source:
                raise RuntimeError("web shell interpolates an untrusted plugin title as HTML")
            if "title.textContent = summary.title" not in source:
                raise RuntimeError("web shell does not safely render plugin navigation titles")
            if "openEmbeddedApp(app)" not in source:
                raise RuntimeError("web shell is missing the safe embedded-app action")
            if (
                "Interrupted backups" not in source
                or "list_staging" not in source
                or "recover_staging" not in source
                or "Publish version" not in source
                or "Discard partial" not in source
            ):
                raise RuntimeError("web shell is missing interrupted-backup recovery actions")
            expect_status(lambda: request(opener, "/favicon.ico"), 204)
            with request(opener, "/favicon.svg") as response:
                if response.headers.get_content_type() != "image/svg+xml" or b"<svg" not in response.read():
                    raise RuntimeError("web shell favicon SVG is missing or has an unsafe content type")
            expect_status(lambda: request(opener, "/api/v1/auth/oidc/unconfigured/start"), 404)
            expect_status(lambda: request(opener, "/api/v1/auth/passkeys"), 404)
            with request(opener, "/api/v1/auth/oidc/providers") as response:
                if json.load(response) != []:
                    raise RuntimeError("unconfigured OIDC provider was unexpectedly exposed")
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/auth/bootstrap",
                    {
                        "username": "e2eadmin",
                        "display_name": "E2E Administrator",
                        "password": "e2e-password-is-long-enough",
                    },
                ),
                201,
            )
            with request(opener, "/api/v1/auth/status") as response:
                if json.load(response).get("has_users") is not True:
                    raise RuntimeError("bootstrap did not make local authentication available")
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/auth/login",
                    {"username": "e2eadmin", "password": "p" * 1025},
                ),
                401,
            )
            with request(
                opener,
                "/api/v1/auth/login",
                {"username": "e2eadmin", "password": "e2e-password-is-long-enough"},
            ) as response:
                login = json.load(response)
                session_cookie = response.headers.get("Set-Cookie", "")
            csrf = login["csrf_token"]
            if "token" in login:
                raise RuntimeError("browser login response exposed the HttpOnly session token")
            with request(
                opener,
                "/api/v1/plugins/network.external-exposure/operations/plan",
                {},
                login["csrf_token"],
            ) as response:
                exposure_plan = json.load(response)
            if (
                not isinstance(exposure_plan.get("port_forwards"), list)
                or not isinstance(exposure_plan.get("firewall_bindings"), list)
                or not isinstance(exposure_plan.get("dns_targets"), list)
                or exposure_plan.get("firewall_provider") != "firewall.unconfigured"
            ):
                raise RuntimeError("loopback external exposure plan is malformed or unexpectedly enabled")
            try:
                request(
                    opener,
                    "/api/v1/plugins/network.external-exposure/operations/apply_firewall",
                    {},
                    login["csrf_token"],
                )
            except urllib.error.HTTPError as error:
                details = json.loads(error.read().decode("utf-8"))
                if error.code != 403 or "elevation token required" not in details.get("error", ""):
                    raise RuntimeError("protected firewall operation did not require elevation") from error
            else:
                raise RuntimeError("protected firewall operation ran without elevation")
            try:
                with request(
                    opener,
                    "/api/v1/auth/host-access-token/challenge",
                    {"password": "e2e-password-is-long-enough"},
                    login["csrf_token"],
                ) as response:
                    elevation = json.load(response)
            except urllib.error.HTTPError as error:
                raise RuntimeError(
                    "password-only loopback step-up failed: "
                    + error.read().decode("utf-8", errors="replace")
                ) from error
            elevation_token = elevation.get("token")
            if not elevation_token or elevation.get("requires_passkey"):
                raise RuntimeError("password-only loopback step-up did not issue a scoped token")
            try:
                request(
                    opener,
                    "/api/v1/plugins/network.external-exposure/operations/apply_firewall",
                    {},
                    login["csrf_token"],
                    extra_headers={"X-HomeKhelper-Host-Access-Token": elevation_token},
                )
            except urllib.error.HTTPError as error:
                details = json.loads(error.read().decode("utf-8"))
                if error.code != 400 or "firewall provider is disabled" not in details.get("error", ""):
                    raise RuntimeError("disabled loopback firewall provider did not fail closed") from error
            else:
                raise RuntimeError("disabled loopback firewall provider unexpectedly applied rules")
            for attribute in ["HttpOnly", "SameSite=Strict", "Path=/"]:
                if attribute not in session_cookie:
                    raise RuntimeError(f"browser session cookie is missing {attribute}")
            with request(opener, "/api/v1/plugins") as response:
                if not json.load(response):
                    raise RuntimeError("authenticated browser session cannot read plugins without CSRF")
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/plugins/apps.core/operations/upsert",
                    {
                        "id": "csrf-rejected-app",
                        "name": "CSRF rejected app",
                        "url": "https://example.invalid",
                        "embed_url": None,
                        "icon": None,
                        "enabled": True,
                    },
                ),
                403,
            )
            with request(opener, "/api/v1/auth/session") as response:
                restored = json.load(response)
            if restored.get("csrf_token") != csrf or "token" in restored:
                raise RuntimeError("browser session restore did not safely recover the CSRF token")
            expect_authenticated_websocket(cookies)
            with request(
                opener,
                "/api/v1/plugins/files.core/operations/write_text",
                {"path": "api-e2e/chunks.txt", "content": "managed-file-chunk"},
                restored["csrf_token"],
            ) as response:
                if json.load(response).get("written") != "api-e2e/chunks.txt":
                    raise RuntimeError("temporary managed-file fixture was not written")
            chunked_content = bytearray()
            for offset in (0, 7, 14):
                with request(
                    opener,
                    "/api/v1/plugins/files.core/operations/read_chunk",
                    {"path": "api-e2e/chunks.txt", "offset": offset, "limit": 7},
                    restored["csrf_token"],
                ) as response:
                    chunk = json.load(response)
                chunked_content.extend(base64.b64decode(chunk["base64"], validate=True))
                if chunk["size"] != 18 or chunk["next_offset"] != min(offset + 7, 18):
                    raise RuntimeError("managed-file chunk response has invalid boundaries")
            if chunked_content != b"managed-file-chunk":
                raise RuntimeError("authorized managed-file chunks did not reconstruct the source")
            with request(
                opener,
                "/api/v1/plugins/nodes.core/operations/configure",
                {"mode": "mesh", "local_node_id": "api-e2e-node", "master_node_id": None},
                restored["csrf_token"],
            ) as response:
                if json.load(response).get("local_node_id") != "api-e2e-node":
                    raise RuntimeError("node configuration operation did not persist the local identity")
            with request(
                opener,
                "/api/v1/plugins/nodes.core/operations/list_endpoint_advertisements",
                {"resource": "app:api-e2e"},
                restored["csrf_token"],
            ) as response:
                if json.load(response) != []:
                    raise RuntimeError("new isolated node unexpectedly has endpoint advertisements")
            with request(
                opener,
                "/api/v1/plugins/nodes.core/operations/discover_endpoints",
                {"resource": "app:api-e2e"},
                restored["csrf_token"],
            ) as response:
                discovery = json.load(response)
            if discovery.get("complete") is not False or discovery.get("peers_queried") != 0:
                raise RuntimeError("unconfigured node discovery did not fail cleanly without peer contact")
            with request(opener, "/api/v1/ui/preferences", csrf=restored["csrf_token"]) as response:
                preferences = json.load(response)
            if preferences.get("theme") != "light":
                raise RuntimeError("new user did not receive default server-side UI preferences")
            saved_preferences = {
                "nav": {
                    "home": True,
                    "network": True,
                    "files": False,
                    "apps": True,
                    "management": True,
                },
                "nav_order": ["apps", "home", "network", "files", "management"],
                "widget_order": ["platform", "load", "memory", "uptime"],
                "widget_visibility": {
                    "load": True,
                    "memory": False,
                    "uptime": True,
                    "platform": False,
                },
                "theme": "dark",
                "accent": "violet",
                "motion": "full",
                "profile_photo": None,
            }
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/ui/preferences",
                    saved_preferences,
                    restored["csrf_token"],
                    "PUT",
                ),
                200,
            )
            with request(opener, "/api/v1/ui/preferences", csrf=restored["csrf_token"]) as response:
                if json.load(response) != saved_preferences:
                    raise RuntimeError("server-side UI preferences did not persist")
            invalid_preferences = {**saved_preferences, "theme": "unexpected"}
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/ui/preferences",
                    invalid_preferences,
                    restored["csrf_token"],
                    "PUT",
                ),
                400,
            )
            with request(opener, "/api/v1/plugins", csrf=restored["csrf_token"]) as response:
                plugins = json.load(response)
                if not plugins:
                    raise RuntimeError("authenticated browser session cannot discover plugins")
                if any(plugin["id"] == "vpn.tailnet" for plugin in plugins):
                    raise RuntimeError("disabled Tailnet policy bridge appeared as an installed plugin")
            if any(plugin.get("id") == "backup.sftp" for plugin in plugins):
                sftp_destination = {
                    "id": "api-e2e-offsite",
                    "name": "API E2E offsite",
                    "host": "sftp.example.test",
                    "port": 22,
                    "username": "homekhelper",
                    "remote_path": "/backups/homekhelper",
                    "host_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "credential_secret_key": "api-e2e-offsite-key",
                    "enabled": True,
                }
                expect_status(
                    lambda: request(
                        opener,
                        "/api/v1/plugins/backup.sftp/operations/upsert",
                        {**sftp_destination, "password": "must-not-be-accepted"},
                        restored["csrf_token"],
                    ),
                    400,
                )
                with request(
                    opener,
                    "/api/v1/plugins/backup.sftp/operations/list",
                    {},
                    restored["csrf_token"],
                ) as response:
                    if any(
                        plan.get("id") == sftp_destination["id"] for plan in json.load(response)
                    ):
                        raise RuntimeError("rejected raw SFTP credentials were persisted")
                with request(
                    opener,
                    "/api/v1/plugins/backup.sftp/operations/upsert",
                    sftp_destination,
                    restored["csrf_token"],
                ) as response:
                    saved_sftp_destination = json.load(response)
                if saved_sftp_destination != sftp_destination:
                    raise RuntimeError("SFTP destination API did not persist its safe configuration")
                with request(
                    opener,
                    "/api/v1/plugins/backup.sftp/operations/list",
                    {},
                    restored["csrf_token"],
                ) as response:
                    sftp_plans = json.load(response)
                if sftp_plans != [sftp_destination]:
                    raise RuntimeError("SFTP destination API did not list its saved configuration")
                with request(
                    opener,
                    "/api/v1/plugins/backup.sftp/operations/remove",
                    {"id": sftp_destination["id"]},
                    restored["csrf_token"],
                ) as response:
                    removed_sftp_destination = json.load(response)
                if removed_sftp_destination.get("removed") != sftp_destination["id"]:
                    raise RuntimeError("SFTP plan removal returned an unexpected result")
                sftp_plan_api_verified = True
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/plugins/not-an-external-plugin/enabled",
                    {"enabled": False},
                    restored["csrf_token"],
                    "PUT",
                ),
                404,
            )
            with request(opener, "/api/v1/plugins/external", csrf=restored["csrf_token"]) as response:
                if json.load(response) != []:
                    raise RuntimeError("daemon exposed plugins without an installed external-plugin generation")
            with request(opener, "/api/v1/ui/contributions", csrf=restored["csrf_token"]) as response:
                contributions = json.load(response)
                if any(plugin_id == "vpn.tailnet" for plugin_id, _ in contributions):
                    raise RuntimeError("disabled Tailnet policy bridge appeared in the web UI")
                archive_actions = [
                    item
                    for plugin_id, item in contributions
                    if plugin_id == "archive.core" and item.get("type") == "file_action"
                ]
                if not any(
                    item.get("id") == "zip.create"
                    and item.get("download_result_field") == "created"
                    and item.get("directories") is True
                    for item in archive_actions
                ):
                    raise RuntimeError(
                        "managed file explorer is missing its declared folder ZIP download action"
                    )
            backup_source = Path(state_dir) / "files" / "api-e2e-backup-source"
            backup_source.mkdir(parents=True)
            (backup_source / "recovery.txt").write_text("verified backup recovery", encoding="utf-8")
            backup_job = {
                "id": "api-recovery",
                "name": "API recovery test",
                "source": "files/api-e2e-backup-source",
                "destination": "api-e2e-recovery",
                "enabled": True,
                "keep_versions": None,
            }
            with request(
                opener,
                "/api/v1/plugins/backup.core/operations/upsert",
                backup_job,
                restored["csrf_token"],
            ) as response:
                if json.load(response)["id"] != backup_job["id"]:
                    raise RuntimeError("backup recovery fixture job was not persisted")
            with request(
                opener,
                "/api/v1/plugins/backup.core/operations/run",
                {"id": backup_job["id"]},
                restored["csrf_token"],
            ) as response:
                backup_result = json.load(response)
            backup_version = backup_result["version"]
            backup_destination = Path(state_dir) / "data" / "backups" / "api-e2e-recovery"
            completed_backup = backup_destination / backup_version
            interrupted_backup = backup_destination / f".{backup_version}.staging"
            completed_backup.rename(interrupted_backup)
            with request(
                opener,
                "/api/v1/plugins/backup.core/operations/list_staging",
                {"id": backup_job["id"]},
                restored["csrf_token"],
            ) as response:
                staged_versions = json.load(response)
            if staged_versions != [{"version": backup_version, "verified": True}]:
                raise RuntimeError("backup API did not identify and verify the interrupted version")
            bad_confirmation = {
                "id": backup_job["id"],
                "version": backup_version,
                "action": "publish",
                "confirmation": "RECOVER BACKUP api-recovery VERSION incorrect ACTION PUBLISH",
            }
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/plugins/backup.core/operations/recover_staging",
                    bad_confirmation,
                    restored["csrf_token"],
                ),
                400,
            )
            if not interrupted_backup.is_dir() or completed_backup.exists():
                raise RuntimeError("rejected backup recovery modified the staged or final version")
            with request(
                opener,
                "/api/v1/plugins/backup.core/operations/recover_staging",
                {
                    "id": backup_job["id"],
                    "version": backup_version,
                    "action": "publish",
                    "confirmation": f"RECOVER BACKUP api-recovery VERSION {backup_version} ACTION PUBLISH",
                },
                restored["csrf_token"],
            ) as response:
                if json.load(response) != {"version": backup_version, "action": "publish"}:
                    raise RuntimeError("backup API did not publish the verified interrupted version")
            if not (completed_backup / "recovery.txt").is_file() or interrupted_backup.exists():
                raise RuntimeError("backup API recovery did not atomically publish its staged payload")
            browser_cookie = next(
                (item.value for item in cookies if item.name == "homekhelper_session"),
                None,
            )
            if not browser_cookie:
                raise RuntimeError("browser session cookie was unavailable for bearer isolation test")
            expect_status(
                lambda: urllib.request.urlopen(
                    urllib.request.Request(
                        f"{BASE_URL}/api/v1/plugins",
                        headers={"Authorization": f"Bearer {browser_cookie}"},
                    ),
                    timeout=2,
                ),
                401,
            )
            with request(opener, "/api/v1/auth/tokens", {}, restored["csrf_token"], "POST") as response:
                api_token = json.load(response).get("token")
            if not isinstance(api_token, str) or len(api_token) != 64:
                raise RuntimeError("API token was not returned exactly once as an opaque credential")
            bearer_request = urllib.request.Request(
                f"{BASE_URL}/api/v1/plugins",
                headers={"Authorization": f"Bearer {api_token}"},
            )
            with urllib.request.urlopen(bearer_request, timeout=2) as response:
                if not json.load(response):
                    raise RuntimeError("opaque API token cannot authenticate an API client")
            revoke_request = urllib.request.Request(
                f"{BASE_URL}/api/v1/auth/tokens/current",
                method="DELETE",
                headers={"Authorization": f"Bearer {api_token}"},
            )
            with urllib.request.urlopen(revoke_request, timeout=2) as response:
                if json.load(response) != {"revoked": True}:
                    raise RuntimeError("API token revocation did not report success")
            expect_status(lambda: urllib.request.urlopen(bearer_request, timeout=2), 401)
            with request(
                opener,
                "/api/v1/plugins/apps.core/operations/list",
                {},
                restored["csrf_token"],
            ) as response:
                if json.load(response) != []:
                    raise RuntimeError("new isolated app registry was not empty")
            with request(
                opener,
                "/api/v1/plugins/apps.core/operations/list_catalog",
                {},
                restored["csrf_token"],
            ) as response:
                if json.load(response) != []:
                    raise RuntimeError("new isolated app catalog was not empty")
            catalog_entry = {
                "manifest_version": 1,
                "id": "e2e-catalog-app",
                "name": "E2E catalog app",
                "runtime": "docker",
                "description": "An immutable integration catalog entry.",
                "package": {
                    "format_version": 1,
                    "image": "registry.example/e2e@sha256:" + "a" * 64,
                },
            }
            with request(
                opener,
                "/api/v1/plugins/apps.core/operations/upsert_catalog",
                catalog_entry,
                restored["csrf_token"],
            ) as response:
                if json.load(response) != catalog_entry:
                    raise RuntimeError("catalog operation did not persist its versioned entry")
            with request(
                opener,
                "/api/v1/plugins/apps.core/operations/remove_catalog",
                {"id": "e2e-catalog-app"},
                restored["csrf_token"],
            ) as response:
                if json.load(response) != {"removed": "e2e-catalog-app"}:
                    raise RuntimeError("catalog removal did not report the removed entry")
            with request(
                opener,
                "/api/v1/plugins/apps.core/operations/list_catalog",
                {},
                restored["csrf_token"],
            ) as response:
                if json.load(response) != []:
                    raise RuntimeError("catalog removal did not delete its persisted entry")
            with request(
                opener,
                "/api/v1/plugins/apps.core/operations/upsert",
                {
                    "id": "e2e-app",
                    "name": "E2E app",
                    "url": "https://example.invalid",
                    "embed_url": None,
                    "icon": None,
                    "enabled": True,
                },
                restored["csrf_token"],
            ) as response:
                if json.load(response)["id"] != "e2e-app":
                    raise RuntimeError("app operation did not persist its safe launcher")
            share_directory = Path(state_dir) / "data" / "shares" / "e2e-share"
            share_directory.mkdir(parents=True)
            with request(
                opener,
                "/api/v1/plugins/shares.core/operations/upsert",
                {
                    "id": "e2e-share",
                    "name": "E2E Share",
                    "path": "e2e-share",
                    "protocol": "webdav",
                    "read_only": True,
                    "allowed_clients": ["192.168.1.0/24"],
                },
                restored["csrf_token"],
            ) as response:
                if json.load(response)["id"] != "e2e-share":
                    raise RuntimeError("share operation did not persist its managed definition")
            with request(
                opener,
                "/api/v1/plugins/shares.core/operations/list",
                {},
                restored["csrf_token"],
            ) as response:
                if [share["id"] for share in json.load(response)] != ["e2e-share"]:
                    raise RuntimeError("share operation did not return its persisted definition")
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/plugins/shares.core/operations/upsert",
                    {
                        "id": "unsafe-nfs",
                        "name": "Unsafe NFS",
                        "path": "e2e-share",
                        "protocol": "nfs",
                        "read_only": True,
                        "allowed_clients": ["0.0.0.0/0"],
                    },
                    restored["csrf_token"],
                ),
                400,
            )
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/plugins/shares.core/operations/remove",
                    {"id": "e2e-share"},
                    restored["csrf_token"],
                ),
                200,
            )
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/users",
                    {
                        "username": "e2euser",
                        "display_name": "E2E User",
                        "password": "e2e-user-password-is-long-enough",
                    },
                    csrf,
                ),
                201,
            )
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/groups",
                    {"name": "e2e-group", "display_name": "E2E group"},
                    csrf,
                ),
                201,
            )
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/groups/e2e-group/members",
                    {"username": "e2euser", "member": True},
                    csrf,
                ),
                200,
            )
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/groups/e2e-group",
                    csrf=csrf,
                    method="DELETE",
                ),
                204,
            )
            with request(opener, "/api/v1/users", csrf=csrf) as response:
                e2e_user = next(user for user in json.load(response) if user["username"] == "e2euser")
                if "e2e-group" in e2e_user["groups"]:
                    raise RuntimeError("deleted group membership remained on a user")
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/groups/e2e-group",
                    csrf=csrf,
                    method="DELETE",
                ),
                400,
            )
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/users",
                    {
                        "username": "limiteduser",
                        "display_name": "Limited User",
                        "password": "limited-user-password-is-long-enough",
                    },
                    csrf,
                ),
                201,
            )
            # Exercise the same resource-visibility path used by the administrator UI: an
            # administrator creates a group, grants it narrowly-scoped access, and a member
            # observes only the permitted launcher.  This must not depend on a direct user
            # allow rule, otherwise group membership regressions can remain invisible.
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/groups",
                    {"name": "limited-group", "display_name": "Limited group"},
                    csrf,
                ),
                201,
            )
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/groups/limited-group/members",
                    {"username": "limiteduser", "member": True},
                    csrf,
                ),
                200,
            )
            with request(opener, "/api/v1/users", csrf=csrf) as response:
                limited_user = next(
                    user for user in json.load(response) if user["username"] == "limiteduser"
                )
            if limited_user["groups"] != ["limited-group"]:
                raise RuntimeError("administrator group assignment did not persist for limiteduser")
            limited_cookies = http.cookiejar.CookieJar()
            limited_opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(limited_cookies)
            )
            with request(
                limited_opener,
                "/api/v1/auth/login",
                {"username": "limiteduser", "password": "limited-user-password-is-long-enough"},
            ) as response:
                limited_csrf = json.load(response)["csrf_token"]
            context_rule = {
                "id": "e2e-context-spoof",
                "priority": 100,
                "subject": {"context": {"key": "source_ip", "value": "100.64.0.12"}},
                "resource": "diagnostic:network",
                "action": "diagnostic.read",
                "effect": "allow",
            }
            policy_access_rule = {
                "id": "e2e-policy-diagnostic-access",
                "priority": 100,
                "subject": {"user": "limiteduser"},
                "resource": "policy",
                "action": "policy.manage",
                "effect": "allow",
            }
            expect_status(lambda: request(opener, "/api/v1/policy/rules", context_rule, csrf), 200)
            expect_status(lambda: request(opener, "/api/v1/policy/rules", policy_access_rule, csrf), 200)
            with request(
                limited_opener,
                "/api/v1/policy/check",
                {
                    "resource": "diagnostic:network",
                    "action": "diagnostic.read",
                    "context": {"source_ip": "100.64.0.12"},
                },
                limited_csrf,
            ) as response:
                if json.load(response)["allowed"]:
                    raise RuntimeError("policy diagnostic accepted caller-supplied trusted context")
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/policy/rules/e2e-context-spoof",
                    csrf=csrf,
                    method="DELETE",
                ),
                200,
            )
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/policy/rules/e2e-policy-diagnostic-access",
                    csrf=csrf,
                    method="DELETE",
                ),
                200,
            )
            expect_status(
                lambda: request(
                    limited_opener,
                    "/api/v1/plugins/apps.core/operations/upsert",
                    {
                        "id": "limited-app",
                        "name": "Limited app",
                        "url": "https://example.invalid",
                        "embed_url": None,
                        "icon": None,
                        "enabled": True,
                    },
                    limited_csrf,
                ),
                403,
            )
            allow_rule = {
                "id": "e2e-allow-limited-apps",
                "priority": 100,
                "subject": {"group": "limited-group"},
                "resource": "app:limited-app",
                "action": "app.manage",
                "effect": "allow",
            }
            expect_status(lambda: request(opener, "/api/v1/policy/rules", allow_rule, csrf), 200)
            invalid_rule = {**allow_rule, "id": "invalid-rule", "resource": "plugin:*:apps*"}
            expect_status(lambda: request(opener, "/api/v1/policy/rules", invalid_rule, csrf), 400)
            editable_rule = {
                "id": "e2e-editable-acl-rule",
                "priority": 100,
                "subject": {"user": "limiteduser"},
                "resource": "app:limited-app",
                "action": "app.view",
                "effect": "allow",
            }
            expect_status(lambda: request(opener, "/api/v1/policy/rules", editable_rule, csrf), 200)
            edited_rule = {**editable_rule, "priority": 25, "effect": "deny"}
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/policy/rules/e2e-editable-acl-rule",
                    edited_rule,
                    csrf,
                    method="PUT",
                ),
                200,
            )
            with request(opener, "/api/v1/policy/rules", csrf=csrf) as response:
                current_rule = next(
                    rule for rule in json.load(response) if rule["id"] == "e2e-editable-acl-rule"
                )
            if current_rule != edited_rule:
                raise RuntimeError("ACL replacement did not persist the edited rule")
            mismatched_rule = {**edited_rule, "id": "another-rule"}
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/policy/rules/e2e-editable-acl-rule",
                    mismatched_rule,
                    csrf,
                    method="PUT",
                ),
                400,
            )
            expect_status(
                lambda: request(
                    limited_opener,
                    "/api/v1/policy/rules/e2e-editable-acl-rule",
                    edited_rule,
                    limited_csrf,
                    method="PUT",
                ),
                403,
            )
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/policy/rules/e2e-editable-acl-rule",
                    csrf=csrf,
                    method="DELETE",
                ),
                200,
            )
            expect_status(
                lambda: request(
                    limited_opener,
                    "/api/v1/plugins/apps.core/operations/upsert",
                    {
                        "id": "limited-app",
                        "name": "Limited app",
                        "url": "https://example.invalid",
                        "embed_url": None,
                        "icon": None,
                        "enabled": True,
                    },
                    limited_csrf,
                ),
                200,
            )
            expect_status(
                lambda: request(
                    limited_opener,
                    "/api/v1/plugins/apps.core/operations/upsert",
                    {
                        "id": "other-app",
                        "name": "Other app",
                        "url": "https://example.invalid",
                        "embed_url": None,
                        "icon": None,
                        "enabled": True,
                    },
                    limited_csrf,
                ),
                403,
            )
            list_rule = {
                "id": "e2e-view-apps-shell",
                "priority": 100,
                "subject": {"group": "limited-group"},
                "resource": "plugin:apps.core",
                # Entering the Apps workspace is a plugin boundary. Individual launchers are
                # then filtered by their separate app:<id> / app.view rules below.
                "action": "plugin.view",
                "effect": "allow",
            }
            view_rule = {
                "id": "e2e-view-limited-app",
                "priority": 100,
                "subject": {"group": "limited-group"},
                "resource": "app:limited-app",
                "action": "app.view",
                "effect": "allow",
            }
            expect_status(lambda: request(opener, "/api/v1/policy/rules", list_rule, csrf), 200)
            expect_status(lambda: request(opener, "/api/v1/policy/rules", view_rule, csrf), 200)
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/plugins/apps.core/operations/upsert",
                    {
                        "id": "disabled-app",
                        "name": "Disabled app",
                        "url": "https://example.invalid",
                        "embed_url": None,
                        "icon": None,
                        "enabled": False,
                    },
                    csrf,
                ),
                200,
            )
            disabled_view_rule = {
                **view_rule,
                "id": "e2e-view-disabled-app",
                "resource": "app:disabled-app",
            }
            expect_status(
                lambda: request(opener, "/api/v1/policy/rules", disabled_view_rule, csrf), 200
            )
            with request(
                limited_opener,
                "/api/v1/plugins/apps.core/operations/list",
                {},
                limited_csrf,
            ) as response:
                visible_apps = json.load(response)
            if [app["id"] for app in visible_apps] != ["limited-app"]:
                raise RuntimeError(
                    f"app list exposed an unauthorized or disabled application: {visible_apps}"
                )
            # These valid group names normalize to the same readable UI slug if the
            # Apps-workspace helper rule uses lossy punctuation replacement. Keep their
            # grants distinct, then prove that removing each rule changes the real API
            # authorization without affecting the other group.
            collision_groups = (
                ("team:ops", "group-team-ops-apps-core-view"),
                ("team-ops", "group-team-ops-apps-core-view-1"),
            )
            collision_view_rule_ids = ("team-ops-app-view", "team-dash-app-view")
            for group_name, _rule_id in collision_groups:
                expect_status(
                    lambda group_name=group_name: request(
                        opener,
                        "/api/v1/groups",
                        {"name": group_name, "display_name": group_name},
                        csrf,
                    ),
                    201,
                )
                expect_status(
                    lambda group_name=group_name: request(
                        opener,
                        f"/api/v1/groups/{urllib.parse.quote(group_name, safe='')}/members",
                        {"username": "limiteduser", "member": True},
                        csrf,
                    ),
                    200,
                )
            for (group_name, rule_id), view_rule_id in zip(
                collision_groups, collision_view_rule_ids, strict=True
            ):
                group_workspace_rule = {
                    "id": rule_id,
                    "priority": 100,
                    "subject": {"group": group_name},
                    "resource": "plugin:apps.core",
                    "action": "plugin.view",
                    "effect": "allow",
                }
                expect_status(
                    lambda group_workspace_rule=group_workspace_rule: request(
                        opener, "/api/v1/policy/rules", group_workspace_rule, csrf
                    ),
                    200,
                )
                group_app_rule = {
                    "id": view_rule_id,
                    "priority": 100,
                    "subject": {"group": group_name},
                    "resource": "app:limited-app",
                    "action": "app.view",
                    "effect": "allow",
                }
                expect_status(
                    lambda group_app_rule=group_app_rule: request(
                        opener, "/api/v1/policy/rules", group_app_rule, csrf
                    ),
                    200,
                )
            # Remove the original group's rules to isolate the two collision-prone grants.
            for base_rule_id in ("e2e-view-apps-shell", "e2e-view-limited-app"):
                expect_status(
                    lambda base_rule_id=base_rule_id: request(
                        opener,
                        f"/api/v1/policy/rules/{urllib.parse.quote(base_rule_id, safe='')}",
                        csrf=csrf,
                        method="DELETE",
                    ),
                    200,
                )
            for (group_name, _workspace_rule_id), view_rule_id in zip(
                collision_groups, collision_view_rule_ids, strict=True
            ):
                with request(
                    limited_opener,
                    "/api/v1/plugins/apps.core/operations/list",
                    {},
                    limited_csrf,
                ) as response:
                    if [app["id"] for app in json.load(response)] != ["limited-app"]:
                        raise RuntimeError(
                            f"Apps access was lost while group {group_name} remained allowed"
                        )
                expect_status(
                    lambda view_rule_id=view_rule_id: request(
                        opener,
                        f"/api/v1/policy/rules/{urllib.parse.quote(view_rule_id, safe='')}",
                        csrf=csrf,
                        method="DELETE",
                    ),
                    200,
                )
                if view_rule_id == collision_view_rule_ids[0]:
                    with request(
                        limited_opener,
                        "/api/v1/plugins/apps.core/operations/list",
                        {},
                        limited_csrf,
                    ) as response:
                        if [app["id"] for app in json.load(response)] != ["limited-app"]:
                            raise RuntimeError("removing one group ACL revoked the other group's access")
            with request(
                limited_opener,
                "/api/v1/plugins/apps.core/operations/list",
                {},
                limited_csrf,
            ) as response:
                if json.load(response) != []:
                    raise RuntimeError("removing both group app rules did not hide the app")
            for group_name, workspace_rule_id in collision_groups:
                with request(
                    limited_opener,
                    "/api/v1/plugins/apps.core/operations/list",
                    {},
                    limited_csrf,
                ) as response:
                    if json.load(response) != []:
                        raise RuntimeError("workspace access alone exposed an app without app.view")
                expect_status(
                    lambda workspace_rule_id=workspace_rule_id: request(
                        opener,
                        f"/api/v1/policy/rules/{urllib.parse.quote(workspace_rule_id, safe='')}",
                        csrf=csrf,
                        method="DELETE",
                    ),
                    200,
                )
                if workspace_rule_id == collision_groups[0][1]:
                    with request(
                        limited_opener,
                        "/api/v1/plugins/apps.core/operations/list",
                        {},
                        limited_csrf,
                    ) as response:
                        if json.load(response) != []:
                            raise RuntimeError("removing one workspace ACL revoked the app-only boundary")
            expect_status(
                lambda: request(
                    limited_opener,
                    "/api/v1/plugins/apps.core/operations/list",
                    {},
                    limited_csrf,
                ),
                403,
            )
            # Restore the original rule for the remaining app-management assertions.
            expect_status(
                lambda: request(opener, "/api/v1/policy/rules", list_rule, csrf),
                200,
            )
            expect_status(lambda: request(opener, "/api/v1/policy/rules", view_rule, csrf), 200)
            deny_rule = {**allow_rule, "id": "e2e-deny-limited-apps", "effect": "deny"}
            expect_status(lambda: request(opener, "/api/v1/policy/rules", deny_rule, csrf), 200)
            expect_status(
                lambda: request(
                    limited_opener,
                    "/api/v1/plugins/apps.core/operations/upsert",
                    {
                        "id": "limited-app",
                        "name": "Limited app",
                        "url": "https://example.invalid",
                        "embed_url": None,
                        "icon": None,
                        "enabled": True,
                    },
                    limited_csrf,
                ),
                403,
            )
            expect_status(
                lambda: request(opener, "/api/v1/policy/rules/e2e-deny-limited-apps", csrf=csrf, method="DELETE"),
                200,
            )
            expect_status(
                lambda: request(
                    limited_opener,
                    "/api/v1/plugins/apps.core/operations/upsert",
                    {"id": "limited-app", "name": "Limited app", "url": "https://example.invalid", "embed_url": None, "icon": None, "enabled": True},
                    limited_csrf,
                ),
                200,
            )
            expect_status(
                lambda: request(opener, "/api/v1/policy/rules/e2e-allow-limited-apps", csrf=csrf, method="DELETE"),
                200,
            )
            expect_status(
                lambda: request(
                    limited_opener,
                    "/api/v1/plugins/apps.core/operations/upsert",
                    {"id": "limited-app", "name": "Limited app", "url": "https://example.invalid", "embed_url": None, "icon": None, "enabled": True},
                    limited_csrf,
                ),
                403,
            )
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/users/limiteduser",
                    {"enabled": False},
                    csrf,
                    "PATCH",
                ),
                200,
            )
            expect_status(lambda: request(limited_opener, "/api/v1/plugins"), 401)
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/groups/limited-group",
                    csrf=csrf,
                    method="DELETE",
                ),
                204,
            )
            with request(opener, "/api/v1/users", csrf=csrf) as response:
                limited_user = next(
                    user for user in json.load(response) if user["username"] == "limiteduser"
                )
            if "limited-group" in limited_user["groups"]:
                raise RuntimeError("deleted access group remained assigned to limiteduser")
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/users/e2euser",
                    {"password": "e2e-user-new-password-is-long-enough"},
                    csrf,
                    "PATCH",
                ),
                200,
            )
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/users/e2eadmin",
                    {"enabled": False},
                    csrf,
                    "PATCH",
                ),
                400,
            )
            with request(opener, "/api/v1/audit", csrf=csrf) as response:
                audit = json.load(response)
            if not any(record["action"] == "auth.login" and record["allowed"] for record in audit):
                raise RuntimeError("audit log does not contain successful login")
            if not any(record["action"] == "policy.rule.upsert" and record["allowed"] for record in audit):
                raise RuntimeError("audit log does not contain completed policy mutation")
            if not any(record["action"] == "plugin.operation" and record["allowed"] for record in audit):
                raise RuntimeError("audit log does not contain completed plugin operation")
            if not any(record["action"] == "users.create" and record["allowed"] for record in audit):
                raise RuntimeError("audit log does not contain completed user creation")
            if any(
                record["action"] == "plugin.operation" and record["resource"] == "plugin:apps.core"
                for record in audit
            ):
                raise RuntimeError("read-only plugin query unexpectedly created an audit write")
            expect_status(
                lambda: request(opener, "/api/v1/auth/logout", {}, csrf, "POST"),
                200,
            )
            expect_status(lambda: request(opener, "/api/v1/plugins", csrf=csrf), 401)
            for _ in range(5):
                expect_status(
                    lambda: request(
                        opener,
                        "/api/v1/auth/login",
                        {"username": "throttle-target", "password": "incorrect password"},
                    ),
                    401,
                )
            expect_status(
                lambda: request(
                    opener,
                    "/api/v1/auth/login",
                    {"username": "throttle-target", "password": "incorrect password"},
                ),
                429,
            )
    # A secure-cookie deployment is normally reached through HTTPS at a reverse proxy. The
    # daemon remains loopback HTTP here, but this separate process verifies the exact response
    # policy selected by the explicit external-TLS configuration without trying to send secure
    # browser cookies over HTTP.
    SERVER_PORT = reserve_loopback_port()
    BASE_URL = f"http://127.0.0.1:{SERVER_PORT}"
    with tempfile.TemporaryDirectory(prefix="homekhelper-api-tls-e2e-") as state_dir:
        with isolated_daemon(state_dir, external_tls=True) as (process, stderr):
            wait_for_health(process, stderr)
            with urllib.request.urlopen(f"{BASE_URL}/", timeout=2) as response:
                if response.headers.get("Strict-Transport-Security") != "max-age=15552000":
                    raise RuntimeError("external TLS deployment did not send HSTS")
    run_cloudflare_dns_api_e2e()
    print(
        "API E2E passed: auth, browser CSRF and WebSocket restore, bearer/browser isolation, "
        "ACL-checked file chunks, operations, safe NFS rejection, ACL deny precedence, preferences, "
        "verified backup interruption recovery, first-run bootstrap, "
        "logout, user safety, throttle, audit log, external-TLS HSTS, and Cloudflare DNS "
        "configuration/disable persistence without external traffic"
        + (", and SFTP destination API CRUD without an SFTP connection" if sftp_plan_api_verified else "")
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
