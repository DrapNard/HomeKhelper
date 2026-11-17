#!/usr/bin/env python3
"""Download a small SHA256-verified Debian package dependency bundle."""

from __future__ import annotations

import argparse
import hashlib
import lzma
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path


BASE_URL = "https://deb.debian.org/debian"
SUITES = {"trixie"}
# Debian 13 archive-signing primary key fingerprint.  The keyring file itself may
# come from a disposable package cache; trust is anchored here, not to that directory.
TRIXIE_ARCHIVE_PRIMARY_FINGERPRINT = "04B54C3CDCA79751B16BC6B5225629DF75B188BD"


def paragraphs(data: bytes) -> list[dict[str, str]]:
    text = data.decode("utf-8")
    records: list[dict[str, str]] = []
    for block in text.split("\n\n"):
        fields: dict[str, str] = {}
        current = ""
        for line in block.splitlines():
            if line.startswith((" ", "\t")):
                if current:
                    fields[current] += "\n" + line[1:]
                continue
            name, separator, value = line.partition(":")
            if separator:
                current = name
                fields[name] = value.lstrip()
        if fields.get("Package") and fields.get("Filename"):
            records.append(fields)
    return records


def split_top_level(value: str, separator: str) -> list[str]:
    parts: list[str] = []
    start = depth = 0
    for index, character in enumerate(value):
        if character == "(":
            depth += 1
        elif character == ")":
            depth = max(depth - 1, 0)
        elif character == separator and depth == 0:
            parts.append(value[start:index].strip())
            start = index + 1
    final = value[start:].strip()
    if final:
        parts.append(final)
    return parts


def package_name(dependency: str) -> str | None:
    dependency = re.sub(r"\[[^]]*\]", "", dependency)
    dependency = re.sub(r"<[^>]*>", "", dependency)
    match = re.match(r"\s*([a-z0-9][a-z0-9+.-]*)(?::(?:any|native))?", dependency)
    return match.group(1) if match else None


def parse_provides(value: str) -> set[str]:
    return {
        name
        for item in split_top_level(value, ",")
        if (name := package_name(item)) is not None
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=sorted(SUITES))
    parser.add_argument("destination", type=Path)
    parser.add_argument("--metadata-dir", type=Path, required=True)
    parser.add_argument("packages", nargs="+", help="root package names")
    arguments = parser.parse_args()

    destination = arguments.destination
    if destination.exists() or destination.is_symlink():
        parser.error(f"destination already exists: {destination}")
    destination.mkdir(mode=0o700, parents=True)

    metadata_dir = arguments.metadata_dir
    in_release = metadata_dir / "InRelease"
    keyring = metadata_dir / "debian-archive-keyring.gpg"
    compressed_index = metadata_dir / "Packages.xz"
    if not all(path.is_file() and not path.is_symlink() for path in (in_release, keyring, compressed_index)):
        parser.error("metadata directory must contain InRelease, Packages.xz, and debian-archive-keyring.gpg")
    with tempfile.TemporaryDirectory(prefix="hkh-debian-release-") as temporary:
        release_body = Path(temporary) / "Release"
        verification = subprocess.run(
            [
                "gpgv",
                "--status-fd=1",
                "--keyring",
                str(keyring),
                "--output",
                str(release_body),
                str(in_release),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if verification.returncode != 0:
            raise SystemExit(f"Debian InRelease signature verification failed: {verification.stderr.strip()}")
        valid_signatures = [
            line.split()
            for line in verification.stdout.splitlines()
            if line.startswith("[GNUPG:] VALIDSIG ")
        ]
        if not any(
            len(fields) >= 12 and fields[-1] == TRIXIE_ARCHIVE_PRIMARY_FINGERPRINT
            for fields in valid_signatures
        ):
            raise SystemExit("Debian InRelease is not signed by the pinned Debian 13 archive key")
        release = release_body.read_text(encoding="utf-8")
    if (
        f"Codename: {arguments.suite}" not in release
        or not re.search(r"^Architectures: .*\bamd64\b", release, re.MULTILINE)
    ):
        raise SystemExit("signed Debian Release does not match the requested suite and architecture")
    index_relative = "main/binary-amd64/Packages.xz"
    index_hash = None
    for line in release.splitlines():
        fields = line.split()
        if (
            len(fields) == 3
            and fields[2] == index_relative
            and re.fullmatch(r"[0-9a-fA-F]{64}", fields[0])
        ):
            index_hash = fields[0].lower()
            break
    if index_hash is None:
        raise SystemExit("signed Debian Release lacks the expected Packages.xz SHA256")
    if hashlib.sha256(compressed_index.read_bytes()).hexdigest() != index_hash:
        raise SystemExit("cached Packages.xz does not match the signed Debian Release")
    records = paragraphs(lzma.decompress(compressed_index.read_bytes()))

    available: dict[str, dict[str, str]] = {}
    providers: dict[str, list[dict[str, str]]] = {}
    for record in records:
        if record.get("Architecture") not in {"amd64", "all"}:
            continue
        name = record["Package"]
        available.setdefault(name, record)
        for provided in parse_provides(record.get("Provides", "")):
            providers.setdefault(provided, []).append(record)

    selected: dict[str, dict[str, str]] = {}
    pending = list(arguments.packages)
    while pending:
        requested = pending.pop()
        if requested in selected:
            continue
        record = available.get(requested)
        if record is None:
            raise SystemExit(f"package is absent from Debian {arguments.suite}: {requested}")
        selected[requested] = record
        for field in ("Pre-Depends", "Depends"):
            for group in split_top_level(record.get(field, ""), ","):
                choices = split_top_level(group, "|")
                candidate = next(
                    (
                        available[name]
                        for choice in choices
                        if (name := package_name(choice)) is not None
                        and name in available
                    ),
                    None,
                )
                if candidate is None:
                    candidate = next(
                        (
                            candidate
                            for choice in choices
                            if (name := package_name(choice)) is not None
                            for candidate in providers.get(name, [])
                        ),
                        None,
                    )
                if candidate is None:
                    raise SystemExit(
                        f"cannot resolve dependency for {requested}: {group.strip()}"
                    )
                pending.append(candidate["Package"])

    manifest: list[str] = []
    for name, record in sorted(selected.items()):
        relative = record["Filename"]
        if relative.startswith("/") or ".." in Path(relative).parts:
            raise SystemExit(f"unsafe package path for {name}")
        expected_size = int(record["Size"])
        expected_sha = record["SHA256"].lower()
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            raise SystemExit(f"invalid Debian SHA256 for {name}")
        output = destination / f"{name}.deb"
        request = urllib.request.Request(f"{BASE_URL}/{relative}")
        digest = hashlib.sha256()
        size = 0
        with urllib.request.urlopen(request, timeout=60) as response, output.open("xb") as package:
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > expected_size:
                    raise SystemExit(f"download exceeds advertised size for {name}")
                digest.update(chunk)
                package.write(chunk)
        if size != expected_size or digest.hexdigest() != expected_sha:
            raise SystemExit(f"downloaded Debian package failed size/SHA256 verification: {name}")
        manifest.append(f"{expected_sha}  {output.name}")

    (destination / "SHA256SUMS").write_text("\n".join(manifest) + "\n", encoding="ascii")
    print(f"Downloaded and SHA256-verified {len(manifest)} Debian packages from signed Debian {arguments.suite} metadata into {destination}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, lzma.LZMAError) as error:
        print(f"debian offline package bundle: {error}", file=sys.stderr)
        raise SystemExit(1)
