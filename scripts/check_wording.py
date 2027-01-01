#!/usr/bin/env python3
"""Fail if public copy uses banned words: certified, endorsed, or beat."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_FILES = [
    "README.md",
    "CHANGELOG.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "llms.txt",
    ".github/pull_request_template.md",
]
BANNED = re.compile(r"\b(certified|endorsed|beat)\b", re.IGNORECASE)


def main() -> int:
    errors: list[str] = []
    for rel in PUBLIC_FILES:
        path = ROOT / rel
        if not path.is_file():
            errors.append(f"missing public file: {rel}")
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            match = BANNED.search(line)
            if match:
                errors.append(f"{rel}:{lineno}: banned word {match.group(0)!r}")
    if errors:
        for error in errors:
            print(f"::error::{error}", file=sys.stderr)
        return 1
    print("Public copy has none of the banned words.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
