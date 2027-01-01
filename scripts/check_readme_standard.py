#!/usr/bin/env python3
"""Fail if a README misses the locked Hi Vibes page standard or uses banned words.

Reusable by other Hi Vibes repos:
  python scripts/check_readme_standard.py --readme README.md
  python scripts/check_readme_standard.py --readme README.md --no-hosted-table
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

BANNED = re.compile(r"\b(certified|endorsed|beat)\b", re.IGNORECASE)
HEADING = re.compile(r"^##\s+(.+?)\s*$", re.MULTILINE)
BADGE = re.compile(r"(<img\b|badge\.svg|img\.shields\.io|glama\.ai/.+/badges/)", re.IGNORECASE)
TABLE_ROW = re.compile(r"^\|.+\|$", re.MULTILINE)


def first_heading_index(text: str) -> int:
    match = HEADING.search(text)
    return match.start() if match else len(text)


def section_after(text: str, title_pattern: str) -> str | None:
    headings = list(HEADING.finditer(text))
    for index, match in enumerate(headings):
        if re.search(title_pattern, match.group(1), re.IGNORECASE):
            end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
            return text[match.end() : end]
    return None


def pitch_paragraph(preamble: str) -> str | None:
    blocks = re.split(r"\n\s*\n", preamble)
    for block in blocks:
        stripped = block.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            continue
        if stripped.startswith("<") or stripped.startswith("[![") or BADGE.search(stripped):
            continue
        if stripped.startswith("<!--"):
            continue
        if "Get started" in stripped and "Docs" in stripped:
            continue
        if len(stripped) >= 80 and not stripped.startswith("|") and not stripped.startswith("```"):
            return stripped
    return None


def check_readme(text: str, require_hosted_table: bool, label: str = "README.md") -> list[str]:
    errors: list[str] = []
    preamble = text[: first_heading_index(text)]

    if not BADGE.search(preamble):
        errors.append("missing badge row at the top of the README")

    pitch = pitch_paragraph(preamble)
    if not pitch:
        errors.append("missing one-paragraph pitch before the first ## heading")

    if section_after(text, r"^quickstart$") is None:
        errors.append("missing ## Quickstart section")

    if require_hosted_table:
        hosted = section_after(text, r"hosted or self-hosted")
        if hosted is None:
            errors.append("missing hosted vs self-hosted section")
        elif not TABLE_ROW.search(hosted):
            errors.append("hosted vs self-hosted section has no table")

    related = section_after(text, r"related hi vibes tools")
    if related is None:
        errors.append("missing ## Related Hi Vibes tools section")
    elif not TABLE_ROW.search(related):
        errors.append("related-tools section has no table")

    audit = section_after(text, r"want a person to review your setup")
    if audit is None:
        errors.append("missing audit block heading")
    elif "$495" not in audit or "hivibesllc.com" not in audit:
        errors.append("audit block must mention the $495 review and a hivibesllc.com link")

    for lineno, line in enumerate(text.splitlines(), start=1):
        match = BANNED.search(line)
        if match:
            errors.append(f"{label}:{lineno}: banned word {match.group(0)!r}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--readme", default="README.md")
    parser.add_argument(
        "--hosted-table",
        dest="hosted_table",
        action="store_true",
        default=True,
        help="Require the hosted vs self-hosted table (default for the MCP server).",
    )
    parser.add_argument(
        "--no-hosted-table",
        dest="hosted_table",
        action="store_false",
        help="Skip the hosted vs self-hosted table for non-MCP repos.",
    )
    args = parser.parse_args(argv)
    path = Path(args.readme)
    if not path.is_file():
        print(f"::error::README not found: {path}", file=sys.stderr)
        return 1
    errors = check_readme(path.read_text(encoding="utf-8"), args.hosted_table, str(path))
    if errors:
        for error in errors:
            print(f"::error::{error}", file=sys.stderr)
        return 1
    print(f"{path} matches the Hi Vibes README standard.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
