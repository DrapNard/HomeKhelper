#!/usr/bin/env python3
"""Mock GitHub Releases API and asset downloads without network access."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import urllib.error
from urllib.parse import urlsplit
from urllib.request import Request

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "packaging/github-release-download.py"
SPEC = importlib.util.spec_from_file_location("github_release_download", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class Response:
    status = 200

    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, size: int = -1) -> bytes:
        if size < 0:
            size = len(self.data)
        chunk = self.data[self.offset : self.offset + size]
        self.offset += len(chunk)
        return chunk


class GithubReleaseDownloadTests(unittest.TestCase):
    version = "1.2.3"
    target = "linux-x86_64"
    filename = f"homekhelper-v{version}-{target}.tar"
    asset_url = f"https://github.com/{MODULE.REPOSITORY}/releases/download/v{version}/{filename}"
    archive = b"mock release archive contents"

    def opener_for(self, *, payload: bytes | None = None, mutate: dict | None = None):
        payload = self.archive if payload is None else payload
        asset = {
            "name": self.filename,
            "size": len(self.archive),
            "digest": "sha256:" + hashlib.sha256(self.archive).hexdigest(),
            "browser_download_url": self.asset_url,
        }
        release = {"tag_name": "v1.2.3", "draft": False, "assets": [asset]}
        if mutate:
            if "asset" in mutate:
                asset.update(mutate["asset"])
            if "release" in mutate:
                release.update(mutate["release"])
        api_response = Response(json.dumps(release).encode())
        asset_response = Response(payload)
        calls: list[str] = []

        def opener(request: Request, timeout: int):
            url = request.full_url
            calls.append(url)
            if url == f"{MODULE.API_ROOT}/releases/tags/v1.2.3":
                self.assertEqual(request.get_header("Accept"), "application/vnd.github+json")
                return api_response
            if url == self.asset_url:
                self.assertGreater(timeout, 0)
                return asset_response
            raise AssertionError(f"unexpected requested URL: {url}")

        return opener, calls

    def test_exact_release_digest_is_required_before_archive_publication(self):
        opener, calls = self.opener_for()
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / self.filename
            digest = MODULE.download_release(self.version, self.target, output, opener)
            self.assertEqual(digest, hashlib.sha256(self.archive).hexdigest())
            self.assertEqual(output.read_bytes(), self.archive)
            self.assertEqual(len(calls), 2)
            self.assertEqual(urlsplit(calls[0]).hostname, "api.github.com")
            self.assertEqual(urlsplit(calls[1]).hostname, "github.com")

    def test_mismatching_download_digest_does_not_replace_archive(self):
        opener, _calls = self.opener_for(payload=b"x" * len(self.archive))
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / self.filename
            previous_contents = b"previous trusted release payload"
            output.write_bytes(previous_contents)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                MODULE.download_release(self.version, self.target, output, opener)
            self.assertEqual(output.read_bytes(), previous_contents)
            self.assertFalse(output.with_name(output.name + ".part").exists())

    def test_wrong_repository_url_is_rejected_before_download(self):
        opener, calls = self.opener_for(mutate={"asset": {"browser_download_url": "https://example.com/archive.tar"}})
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(ValueError, "fixed repository"):
                MODULE.download_release(self.version, self.target, Path(temporary) / self.filename, opener)
        self.assertEqual(len(calls), 1)

    def test_missing_digest_and_unpublished_release_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            opener, _ = self.opener_for(mutate={"asset": {"digest": None}})
            with self.assertRaisesRegex(ValueError, "valid SHA-256"):
                MODULE.download_release(self.version, self.target, Path(temporary) / self.filename, opener)
            opener, _ = self.opener_for(mutate={"release": {"draft": True}})
            with self.assertRaisesRegex(ValueError, "publication state"):
                MODULE.download_release(self.version, self.target, Path(temporary) / self.filename, opener)

    def test_substituted_tag_asset_or_oversized_asset_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / self.filename
            opener, calls = self.opener_for(mutate={"release": {"tag_name": "v9.9.9"}})
            with self.assertRaisesRegex(ValueError, "tag or publication"):
                MODULE.download_release(self.version, self.target, output, opener)
            self.assertEqual(len(calls), 1)
            opener, calls = self.opener_for(mutate={"asset": {"name": "another.tar"}})
            with self.assertRaisesRegex(ValueError, "exactly one matching"):
                MODULE.download_release(self.version, self.target, output, opener)
            self.assertEqual(len(calls), 1)
            opener, calls = self.opener_for(mutate={"asset": {"size": MODULE.MAX_ARCHIVE_BYTES + 1}})
            with self.assertRaisesRegex(ValueError, "size is invalid"):
                MODULE.download_release(self.version, self.target, output, opener)
            self.assertEqual(len(calls), 1)

    def test_version_and_target_are_strictly_validated(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / self.filename
            with self.assertRaisesRegex(ValueError, "version"):
                MODULE.download_release("../latest", self.target, output, lambda *_a, **_k: self.fail("network used"))
            with self.assertRaisesRegex(ValueError, "target"):
                MODULE.download_release(self.version, "linux-armv7", output, lambda *_a, **_k: self.fail("network used"))

    def test_download_redirects_must_remain_https_and_github_hosted(self):
        handler = MODULE.HttpsOnlyRedirect()
        request = Request(self.asset_url)
        response = object()
        for unsafe in (
            "http://release-assets.githubusercontent.com/archive.tar",
            "https://example.com/archive.tar",
        ):
            with self.subTest(unsafe=unsafe), self.assertRaises(urllib.error.URLError):
                handler.redirect_request(request, response, 302, "Found", {}, unsafe)
        allowed = handler.redirect_request(
            request,
            response,
            302,
            "Found",
            {},
            "https://release-assets.githubusercontent.com/archive.tar",
        )
        self.assertIsNotNone(allowed)


if __name__ == "__main__":
    unittest.main()
