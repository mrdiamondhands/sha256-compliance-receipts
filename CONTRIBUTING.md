# Contributing

Thank you for helping with sha256-compliance-receipts.

1. Open a pull request against `main`. Do not push to `main` directly.
2. Keep the receipt format stable. A change to canonical JSON, field names, or hash inputs needs a new `schema_version` and new vectors.
3. Keep Python, Node.js, and the browser kit byte-for-byte aligned.
4. Use the standard library and `node:crypto` only. Do not add package dependencies to the kit.
5. Browser tools must keep working offline, with no network calls.
6. Describe receipts as SHA-256 hash-chained tamper-evident receipts, and keep the note that they are not a SEC Rule 17a-4 compliant recordkeeping archive.
7. Keep the scope line: A documented human-review record, not legal advice or a certification.
8. Run the same checks CI runs:

```bash
python3 -m pip install ruff
python3 -m ruff check cli tests scripts
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
python3 cli/receipts.py verify-vectors
node cli/receipts.mjs verify-vectors
python3 scripts/check_readme_standard.py --no-hosted-table
python3 scripts/check_wording.py
python3 scripts/prove_repo_checks.py
```

9. Fill in the pull request template. The Proof section is required: screenshots or real command output, plus the commit SHA.

Public copy must keep the "Not legal advice" line and follow the Hi Vibes wording rules.

By contributing, you agree that your contribution is licensed under the MIT License.
