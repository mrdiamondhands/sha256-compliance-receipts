# Security

Report a vulnerability privately to hivibes@agenttavern.si. Include the file, the steps to reproduce it locally, and the result you expected. Please do not open a public issue for a vulnerability.

## Scope

This repository is a local kit. The command-line tools read and write local files only. The browser verifier and the four pre-check tools run in the browser with the Web Crypto API. They do not upload receipts, form answers, or hashes, and they do not keep a server copy.

Do not put secrets in a receipt payload if that receipt will be shared. A hash shows whether the recorded content changed. It does not hide the content.

## Receipts

Receipts are SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.

A documented human-review record, not legal advice or a certification.

## Automated checks

These workflows read the repository. They do not commit or merge.

- CodeQL scans Python, JavaScript, and GitHub Actions for code issues.
- gitleaks scans git history for secrets. Pull request comments are turned off.
- OpenSSF Scorecard scores supply-chain practices.
- Dependabot opens weekly update pull requests for GitHub Actions. A person reviews those pull requests.

## Supported versions

Security fixes land on the current release, 0.1.0, and on `main`.

Not legal advice. Hi Vibes LLC is not a law firm.
