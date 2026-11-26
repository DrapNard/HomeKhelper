#!/usr/bin/env python3
"""Check the real admin user-row render at narrow Chromium viewport sizes."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import sys
import tempfile
from threading import Thread

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ui_browser_vm_e2e import (  # noqa: E402
    connect_browser,
    evaluate,
    navigate_browser,
    start_chromium,
)


ROOT = Path(__file__).resolve().parent.parent
CSS = (ROOT / "web/style.css").read_text(encoding="utf-8")
APP = (ROOT / "web/app.js").read_text(encoding="utf-8")


def function_source(name: str) -> str:
    signature = f"function {name}("
    start = APP.index(signature)
    opening_brace = APP.index("{", start + len(signature))
    depth = 0
    for index in range(opening_brace, len(APP)):
        if APP[index] == "{":
            depth += 1
        elif APP[index] == "}":
            depth -= 1
            if depth == 0:
                return APP[start : index + 1]
    raise RuntimeError(f"incomplete JavaScript function: {name}")


RENDER_USERS = function_source("renderServerUsers")
RENDER_GROUPS = function_source("renderServerGroups")
HTML = f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="/style.css">
  </head>
  <body>
    <a class="skip-link" href="#main-content">Skip to content</a>
    <div class="shell">
      <aside class="sidebar"></aside>
      <main id="main-content" tabindex="-1">
        <dialog open id="server-settings-dialog" class="settings-dialog settings-dialog--server">
          <form class="settings-dialog-form">
            <div class="settings-tabs" role="tablist"></div>
            <section id="settings-users" class="settings-section">
              <div id="server-users" class="settings-list"></div>
            </section>
            <section id="settings-groups" class="settings-section">
              <div id="server-groups" class="settings-list"></div>
            </section>
          </form>
        </dialog>
      </main>
    </div>
    <script>
      let serverGroups = [];
      let serverUsers = [];
      let serverDirectoryAccess = {{ users: true, groups: true }};
      {RENDER_USERS}
      {RENDER_GROUPS}
      renderServerUsers([{{
        username: 'casey', display_name: 'Casey Home', enabled: true,
        roles: ['administrator'], groups: []
      }}]);
      renderServerGroups([{{ name: 'family', display_name: 'Family' }}]);
    </script>
  </body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = HTML.encode() if self.path == "/" else CSS.encode()
        content_type = "text/html; charset=utf-8" if self.path == "/" else "text/css"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        pass


def inspect_viewport(devtools, width: int) -> dict:
    devtools.command(
        "Emulation.setDeviceMetricsOverride",
        width=width,
        height=844,
        deviceScaleFactor=1,
        mobile=True,
    )
    result = json.loads(
        evaluate(
            devtools,
            """(async () => {
              await new Promise(resolve => requestAnimationFrame(() => setTimeout(resolve, 80)));
              const row = document.querySelector('#server-users .setting-row');
              const actions = row?.querySelector('.setting-row-actions');
              const buttons = actions ? [...actions.querySelectorAll('button')] : [];
              const createUser = document.querySelector('#server-users > .section-title > button');
              const createGroup = document.querySelector('#server-groups > .section-title > button');
              return JSON.stringify({
                viewport: innerWidth,
                rowPresent: Boolean(row),
                actionsPresent: Boolean(actions),
                buttonCount: buttons.length,
                actionsWidth: actions?.clientWidth ?? null,
                actionsScrollWidth: actions?.scrollWidth ?? null,
                buttonHeights: buttons.map(button => button.getBoundingClientRect().height),
                createUserHeight: createUser?.getBoundingClientRect().height ?? null,
                createGroupHeight: createGroup?.getBoundingClientRect().height ?? null,
                skipTarget: document.querySelector('.skip-link')?.getAttribute('href'),
                skipTargetExists: Boolean(document.querySelector('#main-content')),
              });
            })()""",
        ),
    )
    expected = {
        "viewport": width,
        "rowPresent": True,
        "actionsPresent": True,
        "buttonCount": 6,
        "actionsScrollWidth": result["actionsWidth"],
        "createUserHeight": 44,
        "createGroupHeight": 44,
        "skipTarget": "#main-content",
        "skipTargetExists": True,
    }
    if result["viewport"] != width or any(
        result.get(key) != value for key, value in expected.items()
    ):
        raise RuntimeError(f"mobile admin layout mismatch at {width}px: {result}")
    if not all(height >= 44 for height in result["buttonHeights"]):
        raise RuntimeError(f"admin touch targets are smaller than 44px at {width}px: {result}")
    return result


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        debug_port = reservation.getsockname()[1]
    url = f"http://127.0.0.1:{port}/"
    with tempfile.TemporaryDirectory(prefix="homekhelper-mobile-admin-chromium-") as directory:
        profile = Path(directory) / "profile"
        process, stderr_path = start_chromium(profile, debug_port, url)
        devtools = None
        try:
            devtools = connect_browser(
                process,
                debug_port,
                url,
                stderr_path,
                "Chromium did not start for the mobile admin layout test",
            )
            navigate_browser(devtools, process, stderr_path, url)
            results = [
                inspect_viewport(devtools, width)
                for width in (390, 320)
            ]
            print(json.dumps(results, indent=2))
            print("Mobile admin touch targets and skip navigation passed in Chromium.")
        finally:
            if devtools is not None:
                devtools.close()
            process.terminate()
            process.wait(timeout=5)
            server.shutdown()


if __name__ == "__main__":
    main()
