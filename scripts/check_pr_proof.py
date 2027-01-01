#!/usr/bin/env python3
"""Fail if a pull request description has no filled-in Proof section.

Reusable by other Hi Vibes repos:
  python scripts/check_pr_proof.py --body-file pr.md --head-sha "$GITHUB_SHA"
  PR_BODY=... PR_HEAD_SHA=... python scripts/check_pr_proof.py
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

PROOF_HEADING = re.compile(r"^##\s+Proof\s*$", re.IGNORECASE | re.MULTILINE)
NEXT_HEADING = re.compile(r"^##\s+", re.MULTILINE)
SHA = re.compile(r"\b([0-9a-f]{7,40})\b", re.IGNORECASE)
IMAGE = re.compile(r"!\[[^\]]*\]\([^)]+\)")
FENCE = re.compile(r"```(?:text|bash|shell|console)?\n(.*?)```", re.DOTALL)
PLACEHOLDERS = (
    "paste command output here",
    "screenshots or click-through video of the real result, or real command output:",
)


def proof_section(body: str) -> str | None:
    match = PROOF_HEADING.search(body)
    if not match:
        return None
    rest = body[match.end() :]
    next_heading = NEXT_HEADING.search(rest)
    return rest[: next_heading.start()] if next_heading else rest


def filled_output(section: str) -> bool:
    if IMAGE.search(section):
        return True
    for block in FENCE.findall(section):
        text = block.strip()
        if text and text.lower() not in PLACEHOLDERS:
            return True
    stripped = section
    for placeholder in PLACEHOLDERS:
        stripped = re.sub(re.escape(placeholder), "", stripped, flags=re.IGNORECASE)
    lines = [
        line.strip(" -:\t")
        for line in stripped.splitlines()
        if line.strip() and not line.strip().startswith("- Commit SHA")
    ]
    return any(len(line) >= 12 for line in lines)


def check_proof(body: str, head_sha: str | None) -> list[str]:
    errors: list[str] = []
    if not body or not body.strip():
        return ["PR description is empty"]
    section = proof_section(body)
    if section is None:
        return ["PR description has no ## Proof section"]
    if "paste command output here" in section.lower():
        errors.append("Proof section still contains the template placeholder")
    sha_line = re.search(r"commit sha:\s*([0-9a-f]{7,40})", section, re.IGNORECASE)
    found = sha_line.group(1).lower() if sha_line else None
    if not found:
        loose = SHA.search(section)
        found = loose.group(1).lower() if loose else None
    if not found:
        errors.append("Proof section has no commit SHA")
    elif head_sha:
        head = head_sha.lower()
        if not (head.startswith(found) or found.startswith(head[: len(found)])):
            errors.append(f"Proof commit SHA {found} does not match PR head {head_sha}")
    if not filled_output(section):
        errors.append("Proof section has no screenshot, video link, or real command output")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--body-file")
    parser.add_argument("--body")
    parser.add_argument("--head-sha", default=os.environ.get("PR_HEAD_SHA") or os.environ.get("GITHUB_SHA"))
    args = parser.parse_args(argv)
    if args.body_file:
        body = Path(args.body_file).read_text(encoding="utf-8")
    elif args.body is not None:
        body = args.body
    else:
        body = os.environ.get("PR_BODY", "")
    errors = check_proof(body, args.head_sha)
    if errors:
        for error in errors:
            print(f"::error::{error}", file=sys.stderr)
        return 1
    print("PR description has a filled-in Proof section.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
