#!/usr/bin/env python3
"""Exercise hash-checked generation intake on a prepared, loopback-only macOS test daemon.

The generation signer must already be trusted by the root-owned build worker. This test
installs a generation without activating it. Credentials stay in the supplied private file.
"""

import argparse
import base64
import http.cookiejar
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--password-file", type=Path, required=True)
    parser.add_argument("--username", default="macos-buildd-test")
    parser.add_argument("--bootstrap", action="store_true")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("this integration test requires macOS")
    base = "http://127.0.0.1:9080/api/v1"
    jar = http.cookiejar.CookieJar()
    client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    csrf = None

    def request(path, method="GET", body=None, expected=200, use_csrf=True):
        headers = {"Content-Type": "application/json"}
        if csrf and use_csrf:
            headers["x-csrf-token"] = csrf
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
        try:
            response = client.open(req, timeout=120)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read()
            if response.status != expected:
                raise AssertionError(f"{method} {path}: {response.status}, expected {expected}: {raw[:512]!r}")
            return json.loads(raw) if raw else None

    account = {
        "username": args.username,
        "display_name": "macOS Buildd Test",
        "password": args.password_file.read_text().strip(),
    }
    if args.bootstrap:
        request("/auth/bootstrap", "POST", account, expected=201)
    login = request("/auth/login", "POST", account)
    csrf = login["csrf_token"]
    request("/generations/jobs", "POST", {"activate": False}, expected=403, use_csrf=False)
    job = request("/generations/jobs", "POST", {"activate": False}, expected=201)
    files = [
        {"path": str(path.relative_to(args.artifact)),
         "data_base64": base64.b64encode(path.read_bytes()).decode("ascii")}
        for path in sorted(args.artifact.rglob("*")) if path.is_file()
    ]
    request(f"/generations/jobs/{job['id']}/artifact", "PUT", {"files": files})
    result = request(f"/generations/jobs/{job['id']}/start", "POST")
    assert result["state"] == "completed", result
    assert result["activate"] is False, result
    identity = json.loads((args.artifact / "generation.json").read_text())["id"]
    assert result["generation_id"] == identity, result
    tampered = [dict(file) for file in files]
    payload = next(file for file in tampered if file["path"] != "generation.json")
    payload["data_base64"] = base64.b64encode(b"tampered payload").decode("ascii")
    rejected = request("/generations/jobs", "POST", {"activate": False}, expected=201)
    request(f"/generations/jobs/{rejected['id']}/artifact", "PUT", {"files": tampered})
    request(f"/generations/jobs/{rejected['id']}/start", "POST", expected=409)
    jobs = request("/generations/jobs")
    failed = next(item for item in jobs if item["id"] == rejected["id"])
    assert failed["state"] != "completed" and failed["generation_id"] is None, failed
    print(f"macOS cookie/CSRF -> privileged socket -> signed buildd install passed ({identity})")
    print("Tampered generation rejected without a completion receipt")


if __name__ == "__main__":
    main()
