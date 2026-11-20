"""Runtime selection and request normalization for the storage-migration VM gate."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

SUPPORTED_RUNTIMES = frozenset({"docker", "podman"})


def resolve_runtime(requested: str | None) -> str:
    """Resolve the selected runtime, retaining Docker as the backwards-compatible default."""
    runtime = requested or "docker"
    if runtime not in SUPPORTED_RUNTIMES:
        raise ValueError("storage migration runtime must be docker or podman")
    return runtime


def normalize_request_runtime(value: Any, runtime: str) -> Any:
    """Replace runtime selectors in a helper request without changing unrelated strings."""
    selected = resolve_runtime(runtime)
    if isinstance(value, dict):
        return {
            key: selected
            if key == "runtime" and isinstance(child, str) and child in SUPPORTED_RUNTIMES
            else normalize_request_runtime(child, selected)
            for key, child in value.items()
        }
    if isinstance(value, list):
        return [normalize_request_runtime(child, selected) for child in value]
    return value


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    resolve_parser = subparsers.add_parser("resolve")
    resolve_parser.add_argument("runtime", nargs="?")
    rewrite_parser = subparsers.add_parser("rewrite")
    rewrite_parser.add_argument("runtime")
    rewrite_parser.add_argument("request", type=Path)
    arguments = parser.parse_args(argv)

    try:
        runtime = resolve_runtime(arguments.runtime)
        if arguments.command == "resolve":
            print(runtime)
            return 0
        request = json.loads(arguments.request.read_text(encoding="utf-8"))
        normalized = normalize_request_runtime(request, runtime)
        json.dump(normalized, sys.stdout, separators=(",", ":"))
        sys.stdout.write("\n")
        return 0
    except (OSError, json.JSONDecodeError, ValueError) as error:
        parser.error(str(error))
    return 2


if __name__ == "__main__":
    raise SystemExit(_main())
