#!/usr/bin/env python3
"""Compatibility entrypoint for the mocked GitHub release API/download checks."""

from __future__ import annotations

import runpy
from pathlib import Path


runpy.run_path(
    str(Path(__file__).with_name("github_release_download_test.py")),
    run_name="__main__",
)
