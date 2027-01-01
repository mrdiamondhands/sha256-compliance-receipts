#!/usr/bin/env python3
"""Show that each repo check fails on a bad example and passes on this repository."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable


def run(args: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(
        args,
        cwd=cwd or ROOT,
        env=merged,
        text=True,
        capture_output=True,
        check=False,
    )


def expect(name: str, proc: subprocess.CompletedProcess[str], should_pass: bool) -> None:
    print(f"===== {name} =====")
    if proc.stdout:
        print(proc.stdout.rstrip())
    if proc.stderr:
        print(proc.stderr.rstrip())
    passed = proc.returncode == 0
    if passed != should_pass:
        want = "pass" if should_pass else "fail"
        raise SystemExit(f"{name}: expected {want}, exit {proc.returncode}")
    print(f"{name}: {'PASS' if should_pass else 'FAIL as expected'}")


def main() -> int:
    fixtures = ROOT / "tests" / "fixtures"
    expect(
        "README standard on bad fixture",
        run(
            [
                PYTHON,
                "scripts/check_readme_standard.py",
                "--readme",
                str(fixtures / "readme-bad.md"),
                "--no-hosted-table",
            ]
        ),
        False,
    )
    expect(
        "README standard on this repo",
        run(
            [
                PYTHON,
                "scripts/check_readme_standard.py",
                "--readme",
                "README.md",
                "--no-hosted-table",
            ]
        ),
        True,
    )
    expect(
        "PR proof on empty template",
        run(
            [PYTHON, "scripts/check_pr_proof.py", "--body-file", str(fixtures / "pr-body-bad.md")],
            env={"PR_HEAD_SHA": "94b780ee9fa88c61e125473be330a8860ca91280"},
        ),
        False,
    )
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    good_body = (
        "## Proof\n\n"
        f"- Commit SHA: {head}\n"
        "- Screenshots or command output:\n\n"
        "```text\n"
        "PASS\n"
        "```\n"
    )
    expect(
        "PR proof on filled section",
        run(
            [PYTHON, "scripts/check_pr_proof.py", "--body", good_body, "--head-sha", head],
        ),
        True,
    )
    expect(
        "Public wording on this repo",
        run([PYTHON, "scripts/check_wording.py"]),
        True,
    )
    print("All repo checks failed on bad examples and passed on this repository.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
