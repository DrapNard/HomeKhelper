#!/usr/bin/env python3
"""Exercise the configured OpenVSCode API, isolated HTTPS editor, and idle reaper in a VM."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import uuid
from urllib.parse import urlparse

from ui_browser_vm_e2e import (
    DevTools,
    WEBSOCKET_CLOSE_MONITOR_SCRIPT,
    evaluate,
    page_websocket_url,
    sanitized_websocket_connections,
)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True)


IMAGE = (
    "gitpod/openvscode-server@sha256:"
    "5e7b8750749f282940a799ed59ccd02fac698ef6744f9113ac01c0ef8e76485e"
)
DASHBOARD_ORIGIN = os.environ.get(
    "HOMEKHELPER_OPENVSCODE_E2E_DASHBOARD_ORIGIN",
    "https://dashboard.homekhelper.test",
)
RUNTIME = os.environ.get("HOMEKHELPER_OPENVSCODE_E2E_RUNTIME", "docker")
USERNAME = os.environ.get("HOMEKHELPER_OPENVSCODE_E2E_USERNAME", "integration-admin")
if "HOMEKHELPER_OPENVSCODE_E2E_PASSWORD" in os.environ:
    PASSWORD = os.environ["HOMEKHELPER_OPENVSCODE_E2E_PASSWORD"]
elif os.environ.get("HOMEKHELPER_OPENVSCODE_E2E_PASSWORD_STDIN") == "1":
    PASSWORD = sys.stdin.buffer.read().decode()
else:
    raise RuntimeError("supply the disposable guest password through the environment or stdin")
if not PASSWORD:
    raise RuntimeError("the disposable guest password is empty")
CHROMIUM = os.environ.get("HOMEKHELPER_CHROMIUM", "/usr/bin/chromium")
IDLE_SECONDS = 5 * 60
GUEST_SSH_PORT = int(os.environ.get("HOMEKHELPER_OPENVSCODE_E2E_GUEST_SSH_PORT", "0"))
GUEST_SSH_KEY = os.environ.get("HOMEKHELPER_OPENVSCODE_E2E_GUEST_SSH_KEY")
GUEST_SSH_KNOWN_HOSTS = os.environ.get("HOMEKHELPER_OPENVSCODE_E2E_GUEST_KNOWN_HOSTS")


def guest_command(argv: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    if not GUEST_SSH_PORT:
        return subprocess.run(argv, check=check, capture_output=True, text=True)
    if not GUEST_SSH_KEY or not GUEST_SSH_KNOWN_HOSTS:
        raise RuntimeError("host browser mode requires the guest SSH key and known-hosts file")
    remote_command = shlex.join(argv)
    ssh = [
        "ssh",
        "-F",
        "/dev/null",
        "-oBatchMode=yes",
        "-oStrictHostKeyChecking=yes",
        f"-oUserKnownHostsFile={GUEST_SSH_KNOWN_HOSTS}",
        f"-i{GUEST_SSH_KEY}",
        "-p",
        str(GUEST_SSH_PORT),
        "root@127.0.0.1",
        remote_command,
    ]
    return subprocess.run(ssh, check=check, capture_output=True, text=True)


def runtime_command(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return guest_command([RUNTIME, *args], check=check)


_SENSITIVE_LOG_VALUE = re.compile(
    r"(?i)([\"']?[\w.-]*(?:token|ticket|secret|password|passwd|csrf|authorization|cookie|"
    r"api[_-]?key|private[_-]?key|ssh[_-]?key|signing[_-]?key|access[_-]?key)"
    r"[\w.-]*[\"']?\s*[:=]\s*[\"']?)[^\s,;\"'`}]+"
)
_SENSITIVE_QUERY_VALUE = re.compile(
    r"(?i)([?&][^=&#\s]*(?:token|ticket|secret|password|csrf|auth|key)[^=&#\s]*=)[^&#\s]+"
)
_ABSOLUTE_PATH = re.compile(
    r"(?<![\w:])/(?:[A-Za-z0-9._@+-]+/)*[A-Za-z0-9._@+-]+"
)
_SESSION_UUID = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)
_DIAGNOSTIC_LOG_LINE = re.compile(
    r"(?i)(warn|error|fail|websocket|socket|proxy|health|listen|server|exception|reject|close|connection|exit=|oom=|created|started|running|exited|dead)"
)


def redact_openvscode_container_logs(output: str) -> str:
    """Keep useful editor diagnostics while removing credentials and user paths."""
    output = _SENSITIVE_QUERY_VALUE.sub(r"\1[REDACTED]", output)
    output = re.sub(
        r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s,;\"']+",
        r"\1[REDACTED]",
        output,
    )
    output = _SENSITIVE_LOG_VALUE.sub(r"\1[REDACTED]", output)
    output = _ABSOLUTE_PATH.sub("[PATH]", output)
    output = _SESSION_UUID.sub("[SESSION]", output)
    relevant_lines = [
        line[:1000]
        for line in output.splitlines()
        if _DIAGNOSTIC_LOG_LINE.search(line)
    ]
    return "\n".join(relevant_lines[-40:])[-8192:]


def _bounded_runtime_diagnostic(*runtime_args: str) -> subprocess.CompletedProcess[str]:
    """Run a bounded runtime query and return at most 32 KiB from the guest."""
    command = shlex.join(
        [
            "timeout",
            "--signal=TERM",
            "--kill-after=1s",
            "5s",
            RUNTIME,
            *runtime_args,
        ]
    )
    pipeline = f"set -o pipefail; {command} 2>&1 | tail -c 32768"
    return guest_command(["bash", "-o", "pipefail", "-c", pipeline], check=False)


def capture_openvscode_container_diagnostics(session_id: str) -> str:
    """Capture sanitized state/logs before the API removes a failed test session."""
    try:
        canonical_id = str(uuid.UUID(session_id))
    except (ValueError, AttributeError):
        return "OpenVSCode container diagnostics skipped: invalid session identifier."
    if canonical_id != session_id.lower():
        return "OpenVSCode container diagnostics skipped: non-canonical session identifier."

    container_name = f"hk-openvscode-{canonical_id}"
    state = _bounded_runtime_diagnostic(
        "inspect",
        "--format",
        "{{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} error={{.State.Error}}",
        container_name,
    )
    logs = _bounded_runtime_diagnostic(
        "logs", "--timestamps", "--tail", "80", container_name
    )
    state_text = redact_openvscode_container_logs(state.stdout + state.stderr)
    logs_text = redact_openvscode_container_logs(logs.stdout + logs.stderr)
    return (
        "OpenVSCode pre-cleanup container diagnostics "
        f"inspect_exit={state.returncode} logs_exit={logs.returncode}\n"
        f"state: {state_text or '[no diagnostic state output]'}\n"
        f"filtered_logs:\n{logs_text or '[no relevant container log lines]'}"
    )


def main() -> None:
    if RUNTIME not in {"docker", "podman"}:
        raise RuntimeError("runtime must be docker or podman")
    if not DASHBOARD_ORIGIN.startswith("https://"):
        raise RuntimeError("dashboard origin must use HTTPS")

    profile = Path(f"/tmp/homekhelper-openvscode-browser-{secrets.token_hex(12)}")
    profile.mkdir(mode=0o700)
    debug_port = 0
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        debug_port = reservation.getsockname()[1]

    process = subprocess.Popen(
        [
            CHROMIUM,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--ignore-certificate-errors",
            "--host-resolver-rules=MAP *.editor.homekhelper.test 127.0.0.1, MAP dashboard.homekhelper.test 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE localhost",
            f"--user-data-dir={profile}",
            "--remote-debugging-address=127.0.0.1",
            f"--remote-debugging-port={debug_port}",
            DASHBOARD_ORIGIN,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    devtools: DevTools | None = None
    session_id: str | None = None
    fixture_path: str | None = None
    session_expired = False
    try:
        for _ in range(100):
            try:
                devtools = DevTools(page_websocket_url(debug_port))
                break
            except (OSError, urllib.error.URLError):
                time.sleep(0.1)
        if devtools is None:
            raise RuntimeError("Chromium DevTools endpoint did not start")
        devtools.command("Page.enable")
        devtools.command("Network.enable")
        devtools.command("Page.navigate", url=DASHBOARD_ORIGIN)
        time.sleep(0.5)

        login = json.loads(
            evaluate(
                devtools,
                f"""(async () => {{
                    const response = await fetch('/api/v1/auth/login', {{
                      method: 'POST', headers: {{'content-type': 'application/json'}},
                      body: JSON.stringify({{username: {json.dumps(USERNAME)}, password: {json.dumps(PASSWORD)}}})
                    }});
                    const session = await response.json();
                    if (session.csrf_token) sessionStorage.setItem('homekhelper.csrf', session.csrf_token);
                    return JSON.stringify({{status: response.status, csrf: Boolean(session.csrf_token)}});
                }})()""",
            )
        )
        if login != {"status": 200, "csrf": True}:
            raise RuntimeError(f"dashboard login/CSRF setup failed: {login}")

        state = json.loads(
            evaluate(
                devtools,
                """(async () => {
                    const response = await fetch('/api/v1/openvscode/status');
                    return JSON.stringify({status: response.status, ...(await response.json())});
                })()""",
            )
        )
        if state.get("status") != 200 or state.get("ready") is not True:
            raise RuntimeError(f"OpenVSCode API is not ready for this account: {state}")

        fixture_path = f"openvscode-e2e-{secrets.token_hex(8)}.txt"
        write_result = json.loads(
            evaluate(
                devtools,
                f"""(async () => {{
                    const csrf = sessionStorage.getItem('homekhelper.csrf');
                    const response = await fetch('/api/v1/plugins/files.core/operations/write_text', {{
                      method: 'POST', credentials: 'same-origin',
                      headers: {{'content-type': 'application/json', 'x-csrf-token': csrf}},
                      body: JSON.stringify({{path: {json.dumps(fixture_path)}, content: 'runtime e2e editor fixture'}})
                    }});
                    return JSON.stringify({{status: response.status, body: await response.text()}});
                }})()""",
            )
        )
        if write_result["status"] != 200:
            raise RuntimeError(f"could not create ACL-managed editor fixture: {write_result}")

        try:
            started = json.loads(
                evaluate(
                    devtools,
                    f"""(async () => {{
                        const response = await fetch('/api/v1/openvscode/sessions', {{
                          method: 'POST', credentials: 'same-origin',
                          headers: {{'content-type': 'application/json',
                            'x-csrf-token': sessionStorage.getItem('homekhelper.csrf')}},
                          body: JSON.stringify({{selected_file: {json.dumps(fixture_path)}}})
                        }});
                        return JSON.stringify({{status: response.status, body: await response.json()}});
                    }})()""",
                )
            )
        except RuntimeError as error:
            trace = json.dumps(devtools.network_events, sort_keys=True)
            raise RuntimeError(
                f"OpenVSCode session request failed before an API response: {error}; "
                f"sanitized browser request trace={trace}"
            ) from error
        if started["status"] != 200:
            raise RuntimeError(f"API failed to start the pinned editor image: {started}")
        session = started["body"]
        session_id = session["id"]
        uuid.UUID(session_id)
        launch_url = session["launch_url"]
        expected_host = f"{session_id}.editor.homekhelper.test"
        parsed_launch = urlparse(launch_url)
        parsed_origin = urlparse(session["origin"])
        dashboard_port = urlparse(DASHBOARD_ORIGIN).port or 443
        if (
            parsed_launch.scheme != "https"
            or parsed_origin.scheme != "https"
            or parsed_origin.hostname != expected_host
            or parsed_origin.port != dashboard_port
            or parsed_launch.netloc != parsed_origin.netloc
            or parsed_launch.path != "/"
            or "__hk_ticket=" not in parsed_launch.query
        ):
            raise RuntimeError("API returned a malformed isolated-origin launch URL")

        safe_launch_url = parsed_launch._replace(query="", fragment="").geturl()
        print(
            "OpenVSCode editor route target: "
            f"origin=https://{expected_host}:{dashboard_port}; launch_url={safe_launch_url}"
        )
        ticket_probe_config = (
            f"url = {json.dumps(launch_url)}\n"
            f'resolve = "{expected_host}:{dashboard_port}:127.0.0.1"\n'
            "insecure\n"
            "silent\n"
            "show-error\n"
            'output = "/dev/null"\n'
            'write-out = "%{http_code} %{content_type}"\n'
            "max-time = 15\n"
        )
        ticket_probe = subprocess.run(
            ["curl", "--config", "-"],
            check=False,
            capture_output=True,
            input=ticket_probe_config,
            text=True,
        )
        print(
            "OpenVSCode one-time ticket route probe: "
            f"status_and_content_type={ticket_probe.stdout.strip() or 'none'} "
            f"exit_code={ticket_probe.returncode}"
        )
        if ticket_probe.returncode != 0 or not ticket_probe.stdout.startswith("303 "):
            raise RuntimeError("Caddy editor route did not accept the one-time launch ticket")

        delete_probe = json.loads(
            evaluate(
                devtools,
                f"""(async () => {{
                    const response = await fetch('/api/v1/openvscode/sessions/{session_id}', {{
                      method: 'DELETE', credentials: 'same-origin',
                      headers: {{'x-csrf-token': sessionStorage.getItem('homekhelper.csrf')}}
                    }});
                    return JSON.stringify({{status: response.status}});
                }})()""",
            )
        )
        if delete_probe["status"] != 200:
            raise RuntimeError(f"could not remove one-time ticket probe session: {delete_probe}")
        session_id = None
        started = json.loads(
            evaluate(
                devtools,
                f"""(async () => {{
                    const response = await fetch('/api/v1/openvscode/sessions', {{
                      method: 'POST', credentials: 'same-origin',
                      headers: {{'content-type': 'application/json',
                        'x-csrf-token': sessionStorage.getItem('homekhelper.csrf')}},
                      body: JSON.stringify({{selected_file: {json.dumps(fixture_path)}}})
                    }});
                    return JSON.stringify({{status: response.status, body: await response.json()}});
                }})()""",
            )
        )
        if started["status"] != 200:
            raise RuntimeError(f"API could not create a browser session after the ticket probe: {started}")
        session = started["body"]
        session_id = session["id"]
        expected_host = f"{session_id}.editor.homekhelper.test"
        launch_url = session["launch_url"]
        parsed_launch = urlparse(launch_url)
        parsed_origin = urlparse(session["origin"])
        if (
            parsed_launch.scheme != "https"
            or parsed_origin.scheme != "https"
            or parsed_origin.hostname != expected_host
            or parsed_origin.port != dashboard_port
            or parsed_launch.netloc != parsed_origin.netloc
            or parsed_launch.path != "/"
            or "__hk_ticket=" not in parsed_launch.query
        ):
            raise RuntimeError("API returned a malformed browser-session launch URL")
        print(
            "OpenVSCode browser session target: "
            f"origin=https://{expected_host}:{dashboard_port}; "
            f"launch_url={parsed_launch._replace(query='', fragment='').geturl()}"
        )
        route_probe = subprocess.run(
            [
                "curl",
                "--silent",
                "--show-error",
                "--insecure",
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}",
                "--max-time",
                "10",
                "--resolve",
                f"{expected_host}:{dashboard_port}:127.0.0.1",
                f"https://{expected_host}:{dashboard_port}/",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        print(
            "OpenVSCode unauthenticated editor route probe: "
            f"http_status={route_probe.stdout.strip() or 'none'} "
            f"exit_code={route_probe.returncode}"
        )

        devtools.command(
            "Page.addScriptToEvaluateOnNewDocument",
            source=WEBSOCKET_CLOSE_MONITOR_SCRIPT,
        )
        # OpenVSCode may own its durable socket in a dedicated worker. Auto-attach
        # that worker before navigation so CDP can observe the socket from its
        # creation through the idle interval.
        devtools.command(
            "Target.setAutoAttach",
            autoAttach=True,
            waitForDebuggerOnStart=True,
            flatten=True,
        )
        devtools.capture_navigation_network = True
        navigation = devtools.command("Page.navigate", url=launch_url)
        navigation_started = time.monotonic()
        editor = None
        last_evaluation_error = None
        editor_attach_error = None
        expected_origin = session["origin"]
        expected_origin_json = json.dumps(expected_origin)
        # Keep the browser failure report ahead of outer VM/SSH watchdogs. The old 120-second
        # wait could be killed by a caller before Python flushed any useful state to its log.
        deadline = time.monotonic() + 75
        while time.monotonic() < deadline:
            try:
                editor = json.loads(
                    evaluate(
                        devtools,
                        f"""JSON.stringify({{origin_matches: location.origin === {expected_origin_json},
                          path: location.pathname, readyState: document.readyState,
                          hasSearch: Boolean(location.search),
                          workbench: Boolean(document.querySelector('.monaco-workbench')),
                          openWebSockets: window.__hkOpenWebSockets || 0,
                          websocketClosures: (window.__hkWebSocketClosures || []).slice(-20)}})""",
                        timeout=5,
                    )
                )
                worker_types = devtools.attached_target_types.intersection(
                    {"iframe", "worker", "shared_worker", "service_worker"}
                )
                live_worker_sockets = [
                    handshake
                    for handshake in devtools.websocket_handshakes
                    if handshake.get("host") == expected_host
                    and handshake.get("status") == 101
                    and handshake.get("target_type")
                    in {"iframe", "worker", "shared_worker", "service_worker"}
                    and isinstance(handshake.get("connection_key"), str)
                    and (
                        connection := devtools.websocket_connections.get(
                            handshake["connection_key"]
                        )
                    ) is not None
                    and connection.get("closed") is False
                    and connection.get("frame_error") is False
                ]
                if editor["workbench"] and live_worker_sockets:
                    break
                if editor["workbench"] and not worker_types and time.monotonic() - navigation_started > 30:
                    editor_attach_error = (
                        "Chromium CDP did not attach to an OpenVSCode iframe/worker target"
                    )
                    break
                if editor["workbench"] and worker_types and time.monotonic() - navigation_started > 45:
                    editor_attach_error = (
                        "no live editor-host WebSocket appeared on an attached iframe/worker target"
                    )
                    break
            except (json.JSONDecodeError, RuntimeError) as error:
                last_evaluation_error = str(error)
            time.sleep(1)
        if editor_attach_error:
            relevant_network_events = [
                event
                for event in devtools.navigation_events
                if event.get("host") in {expected_host, urlparse(expected_origin).hostname}
            ][-40:]
            raise RuntimeError(
                f"{editor_attach_error}; "
                f"attached_target_types={sorted(devtools.attached_target_types)}; "
                f"websocket_lifecycle={json.dumps(sanitized_websocket_connections(devtools.websocket_connections, expected_host), sort_keys=True)}; "
                f"sanitized_network_events={json.dumps(relevant_network_events, sort_keys=True)}; "
                f"page_open_websocket_count={editor.get('openWebSockets')}; "
                f"sanitized_websocket_closures={json.dumps(editor.get('websocketClosures', []), sort_keys=True)}"
            )
        if (
            not editor
            or not editor["origin_matches"]
            or editor["hasSearch"]
            or not editor["workbench"]
            or not any(
                handshake.get("host") == expected_host
                and handshake.get("status") == 101
                for handshake in devtools.websocket_handshakes
            )
        ):
            editor_network = [
                {
                    name: event[name]
                    for name in (
                        "event",
                        "request_id",
                        "http_method",
                        "path",
                        "status",
                        "errorText",
                        "blockedReason",
                        "corsErrorStatus",
                        "error",
                    )
                    if name in event
                }
                for event in devtools.navigation_events
                if event.get("host") == expected_host
            ][-40:]
            raise RuntimeError(
                "isolated editor browser round trip failed: "
                f"state={editor}; navigate_error={navigation.get('errorText')}; "
                f"last_evaluation_error={last_evaluation_error}; "
                f"websocket_lifecycle={json.dumps(sanitized_websocket_connections(devtools.websocket_connections, expected_host), sort_keys=True)}; "
                f"editor_network={json.dumps(editor_network, sort_keys=True)}"
            )
        cookies = devtools.command("Network.getAllCookies").get("cookies", [])
        editor_cookie = next(
            (cookie for cookie in cookies if cookie.get("name") == "__Host-hk_editor_session"),
            None,
        )
        if (
            not editor_cookie
            or editor_cookie.get("domain") != expected_host
            or editor_cookie.get("path") != "/"
            or editor_cookie.get("secure") is not True
            or editor_cookie.get("httpOnly") is not True
            or editor_cookie.get("sameSite") != "Strict"
        ):
            safe_cookie = {
                key: editor_cookie.get(key) if editor_cookie else None
                for key in ("name", "domain", "path", "secure", "httpOnly", "sameSite")
            }
            raise RuntimeError(f"isolated editor cookie attributes are incorrect: {safe_cookie}")

        container_name = f"hk-openvscode-{session_id}"
        editor_socket_refs = [
            str(handshake["connection_key"])
            for handshake in devtools.websocket_handshakes
            if handshake.get("host") == expected_host
            and handshake.get("status") == 101
            and handshake.get("target_type")
            in {"iframe", "worker", "shared_worker", "service_worker"}
            and isinstance(handshake.get("connection_key"), str)
            and (
                connection := devtools.websocket_connections.get(
                    handshake["connection_key"]
                )
            ) is not None
            and connection.get("closed") is False
            and connection.get("frame_error") is False
        ]
        if not editor_socket_refs:
            raise RuntimeError(
                "no live editor-host WebSocket was observed on an attached iframe/worker target; "
                f"attached_target_types={sorted(devtools.attached_target_types)}; "
                f"websocket_lifecycle={json.dumps(sanitized_websocket_connections(devtools.websocket_connections, expected_host), sort_keys=True)}"
            )

        # Exercise the real staged workspace and publish API against the production image. The
        # first publish must atomically replace the managed file; a second publish after another
        # authorized writer changes the source must report a conflict and preserve both versions.
        def write_editor_copy(content: str) -> None:
            filename = Path(fixture_path).name
            command = f"printf %s {shlex.quote(content)} > {shlex.quote(filename)}"
            runtime_command(
                "exec",
                "--workdir",
                "/workspace",
                container_name,
                "/bin/sh",
                "-lc",
                command,
            )

        def publish_editor_copy() -> dict[str, object]:
            return json.loads(
                evaluate(
                    devtools,
                    f"""(async () => {{
                      const response = await fetch('/api/v1/openvscode/sessions/{session_id}/commit', {{
                        method: 'POST', credentials: 'same-origin',
                        headers: {{'x-csrf-token': sessionStorage.getItem('homekhelper.csrf')}}
                      }});
                      return JSON.stringify({{status: response.status, body: await response.json()}});
                    }})()""",
                )
            )

        def read_managed_file() -> str:
            return guest_command(
                ["cat", "--", f"/var/lib/homekhelper/files/{fixture_path}"]
            ).stdout

        def read_editor_copy() -> str:
            return guest_command(
                [
                    "cat",
                    "--",
                    f"/var/lib/homekhelper/files/openvscode/{session_id}/workspace/{Path(fixture_path).name}",
                ]
            ).stdout

        expected_source = "runtime e2e editor fixture"
        if read_managed_file() != expected_source:
            raise RuntimeError("the managed source changed before editor publication")
        published_content = "published by production OpenVSCode session"
        write_editor_copy(published_content)
        saved = publish_editor_copy()
        if (
            saved.get("status") != 200
            or saved.get("body", {}).get("saved") is not True
            or saved.get("body", {}).get("conflict") is not False
            or read_managed_file() != published_content
        ):
            raise RuntimeError(f"OpenVSCode failed to publish the staged file: {saved}")

        concurrent_content = "written concurrently through files.core"
        concurrent_write = json.loads(
            evaluate(
                devtools,
                f"""(async () => {{
                  const response = await fetch('/api/v1/plugins/files.core/operations/write_text', {{
                    method: 'POST', credentials: 'same-origin',
                    headers: {{'content-type': 'application/json',
                      'x-csrf-token': sessionStorage.getItem('homekhelper.csrf')}},
                    body: JSON.stringify({{path: {json.dumps(fixture_path)},
                      content: {json.dumps(concurrent_content)}}})
                  }});
                  return JSON.stringify({{status: response.status, body: await response.text()}});
                }})()""",
            )
        )
        if concurrent_write.get("status") != 200:
            raise RuntimeError(f"could not simulate a concurrent authorized file edit: {concurrent_write}")
        private_content = "private editor copy retained after conflict"
        write_editor_copy(private_content)
        conflict = publish_editor_copy()
        if (
            conflict.get("status") != 200
            or conflict.get("body", {}).get("saved") is not False
            or conflict.get("body", {}).get("conflict") is not True
            or read_managed_file() != concurrent_content
            or read_editor_copy() != private_content
        ):
            raise RuntimeError(
                "OpenVSCode did not preserve the concurrent source and private recovery copy: "
                f"{conflict}"
            )

        time.sleep(IDLE_SECONDS + 30)
        # Flush queued CDP lifecycle events after the idle interval. A socket
        # that closes or errors and reconnects is still a failed lease check.
        evaluate(devtools, "location.origin")
        active_websockets = int(evaluate(devtools, "window.__hkOpenWebSockets || 0"))
        editor_connections = [
            devtools.websocket_connections.get(connection_key)
            for connection_key in editor_socket_refs
        ]
        if not any(
            connection is not None
            and connection.get("closed") is False
            and connection.get("frame_error") is False
            for connection in editor_connections
        ):
            raise RuntimeError(
                "editor WebSocket closed or errored before the idle interval completed: "
                f"window_count={active_websockets}; "
                f"websocket_lifecycle={json.dumps(sanitized_websocket_connections(devtools.websocket_connections, expected_host), sort_keys=True)}; "
                f"page_close_events={json.dumps(editor.get('websocketClosures', []), sort_keys=True)}"
            )
        running = runtime_command(
            "inspect",
            "--format",
            "{{.State.Running}}",
            container_name,
            check=True,
        ).stdout.strip()
        if running != "true":
            raise RuntimeError("OpenVSCode stopped while its browser WebSocket lease was open")

        process.terminate()
        process.wait(timeout=10)
        devtools.close()
        devtools = None
        deadline = time.monotonic() + IDLE_SECONDS + 60
        while time.monotonic() < deadline:
            result = runtime_command("inspect", container_name, check=False)
            if result.returncode != 0:
                remaining = runtime_command(
                    "ps",
                    "--all",
                    "--format",
                    "{{.Names}}",
                    check=True,
                ).stdout.splitlines()
                if container_name not in remaining:
                    session_expired = True
                    break
            time.sleep(10)
        if not session_expired:
            raise RuntimeError("inactive editor container survived its idle timeout")
        workspace_exists = False
        if GUEST_SSH_PORT:
            workspace_result = guest_command(
                [
                    "python3",
                    "-c",
                    "import pathlib,sys; root=pathlib.Path('/var/lib/homekhelper/files/openvscode').resolve(strict=False); p=root/sys.argv[1]; print('yes' if p.exists() or p.is_symlink() else 'no')",
                    session_id,
                ]
            )
            workspace_exists = workspace_result.stdout.strip() == "yes"
        else:
            workspace = Path("/var/lib/homekhelper/files/openvscode") / session_id
            workspace_exists = workspace.exists() or workspace.is_symlink()
        if workspace_exists:
            raise RuntimeError("idle reaper removed the container but left staged workspace data")
        network = runtime_command(
            "network", "inspect", f"hk-openvscode-net-{session_id}", check=False
        )
        if network.returncode == 0:
            raise RuntimeError("idle reaper removed the container but left its isolated network")
        print(f"OpenVSCode browser, API, idle shutdown, and cleanup passed ({IMAGE}).")
    finally:
        if (
            session_id is not None
            and not session_expired
            and sys.exc_info()[0] is not None
        ):
            try:
                # API cleanup removes the container, so preserve its bounded,
                # redacted state and logs before issuing DELETE below.
                print(capture_openvscode_container_diagnostics(session_id), file=sys.stderr)
            except Exception as diagnostic_error:
                print(
                    "OpenVSCode pre-cleanup diagnostics failed: "
                    f"{type(diagnostic_error).__name__}",
                    file=sys.stderr,
                )
        if devtools is not None:
            if session_id is not None and not session_expired:
                try:
                    devtools.command("Page.navigate", url=DASHBOARD_ORIGIN)
                    time.sleep(0.2)
                    evaluate(
                        devtools,
                        f"""(async () => {{
                            const csrf = sessionStorage.getItem('homekhelper.csrf');
                            await fetch('/api/v1/openvscode/sessions/{session_id}', {{
                              method: 'DELETE', credentials: 'same-origin',
                              headers: {{'x-csrf-token': csrf}}
                            }});
                        }})()""",
                    )
                except Exception:
                    pass
            devtools.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        shutil.rmtree(profile, ignore_errors=True)
        if fixture_path is not None:
            if GUEST_SSH_PORT:
                guest_command(
                    [
                        "python3",
                        "-c",
                        "import pathlib,sys; root=pathlib.Path('/var/lib/homekhelper/files').resolve(strict=True); p=root/sys.argv[1]; p.unlink(missing_ok=True) if p.parent == root and p.is_file() and not p.is_symlink() else None",
                        fixture_path,
                    ],
                    check=False,
                )
            else:
                files_root = Path("/var/lib/homekhelper/files")
                if files_root.is_dir():
                    files_root = files_root.resolve(strict=True)
                    source_file = files_root / fixture_path
                    if source_file.parent == files_root and source_file.is_file() and not source_file.is_symlink():
                        source_file.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
