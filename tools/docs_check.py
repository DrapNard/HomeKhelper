#!/usr/bin/env python3
"""Keep checked-in Markdown documentation structurally safe to publish.

This deliberately has no third-party dependency.  It catches the two failures that have caused
release documentation to be misleading in practice: an unclosed fenced code block swallowing the
rest of a runbook, and a relative documentation link that no longer points at a checked-in file.
"""

from __future__ import annotations

from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
MARKDOWN_FILES = (ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md")))
LINK = re.compile(r"(?<!\!)\[[^]]+\]\(([^)]+)\)")


def check_fences(path: Path, text: str) -> list[str]:
    open_fence: str | None = None
    errors: list[str] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        match = re.match(r"^\s*(`{3,}|~{3,})", line)
        if not match:
            continue
        marker = match.group(1)
        if open_fence is None:
            open_fence = marker[0]
        elif marker[0] == open_fence:
            open_fence = None
    if open_fence is not None:
        errors.append(f"{path.relative_to(ROOT)}: unclosed {open_fence * 3} code fence")
    return errors


def check_links(path: Path, text: str) -> list[str]:
    errors: list[str] = []
    for target in LINK.findall(text):
        target = target.strip().strip("<>")
        if not target or target.startswith(("#", "http://", "https://", "mailto:", "file:")):
            continue
        location = target.split("#", maxsplit=1)[0]
        if not location:
            continue
        resolved = (path.parent / location).resolve()
        try:
            resolved.relative_to(ROOT)
        except ValueError:
            errors.append(f"{path.relative_to(ROOT)}: local link escapes repository: {target}")
            continue
        if not resolved.exists():
            errors.append(f"{path.relative_to(ROOT)}: missing local link target: {target}")
    return errors


def main() -> int:
    errors: list[str] = []
    for path in MARKDOWN_FILES:
        text = path.read_text(encoding="utf-8")
        errors.extend(check_fences(path, text))
        errors.extend(check_links(path, text))
    if errors:
        print("documentation checks failed:", file=sys.stderr)
        print("\n".join(f"- {error}" for error in errors), file=sys.stderr)
        return 1
    print(f"documentation checks passed ({len(MARKDOWN_FILES)} Markdown files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
