#!/usr/bin/env python3
"""Fetch one fixed-repository GitHub Release asset and verify its API SHA-256 digest."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request

REPOSITORY = "DrapNard/HomeKhelper"
API_ROOT = f"https://api.github.com/repos/{REPOSITORY}"
MAX_API_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 4 * 1024 * 1024 * 1024
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[.-][A-Za-z0-9.-]+)?\Z")
HEX_RE = re.compile(r"[0-9a-f]{64}\Z")
ASSET_RE = re.compile(r"homekhelper-v([0-9]+\.[0-9]+\.[0-9]+(?:[.-][A-Za-z0-9.-]+)?)-(linux-x86_64|linux-aarch64)\.tar\Z")
ALLOWED_DOWNLOAD_HOSTS = {
    "api.github.com",
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
}


class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        from urllib.parse import urlsplit

        target = urlsplit(new_url)
        if target.scheme != "https" or target.hostname not in ALLOWED_DOWNLOAD_HOSTS:
            raise urllib.error.URLError("GitHub release redirect left the allowed HTTPS hosts")
        return super().redirect_request(request, response, code, message, headers, new_url)


def _read_bounded(response, limit: int) -> bytes:
    data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("GitHub response exceeds the configured size limit")
    return data


def _api_request(url: str, opener) -> dict:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "HomeKhelper-release-installer",
        },
    )
    with opener(request, timeout=30) as response:
        if response.status != 200:
            raise ValueError(f"GitHub Releases API returned HTTP {response.status}")
        data = _read_bounded(response, MAX_API_BYTES)
    result = json.loads(data)
    if not isinstance(result, dict):
        raise ValueError("GitHub Releases API response must be an object")
    return result


def download_release(version: str, target: str, destination: Path, opener=None) -> str:
    """Download the exact release asset, verify API digest, then atomically publish it."""
    if opener is None:
        opener = urllib.request.build_opener(HttpsOnlyRedirect()).open
    if not VERSION_RE.fullmatch(version):
        raise ValueError("version has an invalid format")
    if target not in {"linux-x86_64", "linux-aarch64"}:
        raise ValueError("unsupported Linux target")
    filename = f"homekhelper-v{version}-{target}.tar"
    release = _api_request(f"{API_ROOT}/releases/tags/v{version}", opener)
    if release.get("tag_name") != f"v{version}" or release.get("draft") is not False:
        raise ValueError("GitHub release tag or publication state does not match the requested version")
    assets = release.get("assets")
    if not isinstance(assets, list):
        raise ValueError("GitHub release asset list is malformed")
    matches = [asset for asset in assets if isinstance(asset, dict) and asset.get("name") == filename]
    if len(matches) != 1:
        raise ValueError("GitHub release must contain exactly one matching platform archive")
    asset = matches[0]
    match = ASSET_RE.fullmatch(filename)
    assert match is not None
    if match.group(1) != version or match.group(2) != target:
        raise ValueError("release archive name does not match its version and target")
    digest = asset.get("digest")
    if not isinstance(digest, str) or not digest.startswith("sha256:") or not HEX_RE.fullmatch(digest[7:]):
        raise ValueError("GitHub release asset has no valid SHA-256 digest")
    size = asset.get("size")
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0 or size > MAX_ARCHIVE_BYTES:
        raise ValueError("GitHub release asset size is invalid or exceeds the archive limit")
    expected_url = f"https://github.com/{REPOSITORY}/releases/download/v{version}/{filename}"
    if asset.get("browser_download_url") != expected_url:
        raise ValueError("GitHub release asset URL does not match the fixed repository and asset")

    from urllib.parse import urlsplit

    parsed = urlsplit(expected_url)
    if parsed.scheme != "https" or parsed.hostname != "github.com" or parsed.query or parsed.fragment:
        raise ValueError("GitHub release asset URL is not an allowed HTTPS URL")
    request = urllib.request.Request(expected_url, headers={"User-Agent": "HomeKhelper-release-installer"})
    temporary = destination.with_name(destination.name + ".part")
    hasher = hashlib.sha256()
    copied = 0
    try:
        with opener(request, timeout=60) as response, temporary.open("xb") as output:
            if response.status != 200:
                raise ValueError(f"GitHub release download returned HTTP {response.status}")
            while True:
                block = response.read(min(1024 * 1024, MAX_ARCHIVE_BYTES + 1 - copied))
                if not block:
                    break
                copied += len(block)
                if copied > MAX_ARCHIVE_BYTES or copied > size:
                    raise ValueError("downloaded release archive exceeds its advertised size")
                hasher.update(block)
                output.write(block)
            output.flush()
            os.fsync(output.fileno())
        if copied != size:
            raise ValueError("downloaded archive size differs from GitHub release metadata")
        actual = hasher.hexdigest()
        if actual != digest[7:]:
            raise ValueError("downloaded release archive SHA-256 does not match GitHub release metadata")
        os.chmod(temporary, 0o600)
        os.replace(temporary, destination)
        return actual
    except Exception:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print("usage: github-release-download.py VERSION TARGET OUTPUT_ARCHIVE", file=sys.stderr)
        return 2
    try:
        digest = download_release(argv[1], argv[2], Path(argv[3]))
    except Exception as error:  # Fail closed with a concise operator-facing message.
        print(f"HomeKhelper GitHub release installer: {error}", file=sys.stderr)
        return 1
    print(digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
