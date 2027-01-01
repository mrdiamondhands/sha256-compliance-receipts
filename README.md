# sha256-compliance-receipts

<p align="center">
  <a href="llms.txt"><img alt="Docs" src="https://img.shields.io/badge/docs-llms.txt-blue"></a>
  <a href="https://github.com/mrdiamondhands/sha256-compliance-receipts/actions/workflows/ci.yml"><img alt="Tests" src="https://github.com/mrdiamondhands/sha256-compliance-receipts/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/mrdiamondhands/sha256-compliance-receipts/releases"><img alt="Downloads" src="https://img.shields.io/github/downloads/mrdiamondhands/sha256-compliance-receipts/total"></a>
  <a href="https://x.com/HiVibesLLC"><img alt="X" src="https://img.shields.io/badge/X-HiVibesLLC-black"></a>
  <a href="https://github.com/mrdiamondhands/sha256-compliance-receipts/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/mrdiamondhands/sha256-compliance-receipts/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/github/license/mrdiamondhands/sha256-compliance-receipts"></a>
</p>

<p align="center">
  <a href="#quickstart"><b>Get started</b></a> ·
  <a href="llms.txt">Docs</a> ·
  <a href="https://hivibesllc.com/trust">Trust Center</a> ·
  <a href="https://hivibesllc.com/verify">Verify a receipt</a> ·
  <a href="https://x.com/HiVibesLLC">X</a>
</p>

sha256-compliance-receipts is a free, zero-dependency kit from Hi Vibes LLC. It is for developers and reviewers who need a local record of a decision and a way to recompute every SHA-256 hash and chain link later. Python, Node.js, and the offline browser verifier produce the same canonical JSON and hashes. The tools read and write local files only. These are SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive. Not legal advice.

## Quickstart

Python 3.10 or later, standard library only. Clone this repository, then run:

```bash
python3 cli/receipts.py create --tenant example-tenant --payload '{"decision":"reviewed","note":"example"}' --recorded-at 2026-12-26T17:00:00Z --out chain.json
python3 cli/receipts.py append --chain chain.json --payload '{"decision":"affirm"}' --recorded-at 2026-12-26T17:05:00Z
python3 cli/receipts.py verify chain.json
```

Expected output from a real run on 1 January 2027:

```text
created chain.json
receipt_hash 1cc19e16f6e3a27b8eaf03586ad537c60306721602e2db82ec81946bcec69e4d
SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.
appended chain.json
receipt_hash a7693bf387ae50adebde63bbc75356ecde501168accc724aa5a000499ec1e2be
SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.
PASS
receipts: 2
tenant_id: example-tenant
head_hash: a7693bf387ae50adebde63bbc75356ecde501168accc724aa5a000499ec1e2be
  [0] sequence=0 tenant=example-tenant ok
  [1] sequence=1 tenant=example-tenant ok
SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.
A documented human-review record, not legal advice or a certification.
```

The same chain verifies with Node.js 18 or later:

```bash
node cli/receipts.mjs verify chain.json
python3 cli/receipts.py verify-vectors
```

`verify` exits `0` on pass and `1` on fail. `verify-vectors` checks the golden chain and the four tamper cases in `vectors/`. A real run of `verify-vectors` printed:

```text
OK valid-chain.json: PASS
OK tampered-field.json: FAIL as expected
OK deleted-receipt.json: FAIL as expected
OK reordered.json: FAIL as expected
OK wrong-tenant.json: FAIL as expected
verify-vectors: 5/5 expectations met
```

Open `browser/verify.html` from disk to check a receipt or chain in the browser. Drop a JSON file or paste JSON. The page uses the Web Crypto API and makes no network requests.

## Compatibility

| Runtime | Version | Dependencies | Role |
|---|---|---|---|
| Python | 3.10+ | Standard library only | `cli/receipts.py`: create, append, verify, verify-vectors |
| Node.js | 18+ | `node:crypto` only | `cli/receipts.mjs`: create, append, verify, verify-vectors |
| Browser | Web Crypto (`crypto.subtle`) | None | `browser/receipt-kit.js`, `browser/verify.html`, and the four pre-check tools |

Python, Node.js, and the browser kit produce byte-for-byte identical canonical JSON and SHA-256 hashes for the same inputs.

## What is in the repository

| Path | Purpose |
|---|---|
| `spec/receipt-format-v1.md` | Canonical JSON rules, genesis `prev_hash`, per-tenant isolation, verification algorithm |
| `schemas/receipt.schema.json` | JSON Schema 2020-12 for one receipt |
| `schemas/chain.schema.json` | JSON Schema 2020-12 for a chain |
| `cli/receipts.py` | Python CLI |
| `cli/receipts.mjs` | Node.js CLI |
| `browser/receipt-kit.js` | Browser canonicalization, hashing, and verification |
| `browser/verify.html` | Offline drag-and-drop and paste verifier |
| `browser/tools/lc-ucp600.html` | Letter of credit UCP 600 document discrepancy pre-check |
| `browser/tools/cbp-foreign-ior.html` | CBP foreign importer of record pre-check, English and Spanish |
| `browser/tools/fmc-osra-demurrage.html` | FMC OSRA 30-day demurrage and detention invoice pre-check |
| `browser/tools/uflpa-bis-traceability.html` | UFLPA / BIS supply-chain traceability document pre-check |
| `vectors/` | One valid 3-receipt chain and four tamper cases |

Each pre-check tool runs locally, keeps the entered data in the browser, and downloads a v1 chain JSON that `browser/verify.html`, `cli/receipts.py`, and `cli/receipts.mjs` can verify.

This repository is the canonical home of receipt format v1. Other Hi Vibes tools copy these schemas and record the copies in their own `schemas/SOURCE.json`.

## Vectors

| File | Expected result |
|---|---|
| `vectors/valid-chain.json` | PASS |
| `vectors/tampered-field.json` | FAIL, edited payload field |
| `vectors/deleted-receipt.json` | FAIL, missing middle receipt |
| `vectors/reordered.json` | FAIL, swapped receipt order |
| `vectors/wrong-tenant.json` | FAIL, cross-tenant chain splice |

## Tests

```bash
python3 -m pip install ruff
python3 -m ruff check cli tests scripts
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
python3 scripts/check_readme_standard.py --no-hosted-table
python3 scripts/check_wording.py
python3 scripts/prove_repo_checks.py
```

## Limits

A hash chain makes later edits, deletions, insertions, and reordering detectable against the recorded hashes and links. Removing the newest receipts, or rewriting a whole chain and recomputing every hash, is detectable only against a head hash or receipt count kept elsewhere. Pass `--expect-head` and `--expect-count` for that check.

The pre-check tools record the fields entered. They do not examine original documents, screen live government lists, or decide a dispute.

These receipts are a documented human-review record, not legal advice or a certification. Hi Vibes LLC is not a law firm, customs broker, lender, or insurer.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## Related Hi Vibes tools

| Tool | What it does |
|---|---|
| [hi-vibes-compliance-mcp](https://github.com/mrdiamondhands/hi-vibes-compliance-mcp) | Read-only MCP server for AI hiring scope checks, citation format checks, and SHA-256 receipts |
| [pqc-receipt-signer](https://github.com/mrdiamondhands/pqc-receipt-signer) | Detached ML-DSA-65 post-quantum signatures for receipts |
| [human-override-log-spec](https://github.com/mrdiamondhands/human-override-log-spec) | Records who owns each decision and every human override |
| [agent-delegation-manifest](https://github.com/mrdiamondhands/agent-delegation-manifest) | Records who delegated what to an agent and who can stop it |
| [mcp-tool-manifest-auditor](https://github.com/mrdiamondhands/mcp-tool-manifest-auditor) | Read-only audit of MCP tool manifests |
| [eval-guardrail-hitl-adapter](https://github.com/mrdiamondhands/eval-guardrail-hitl-adapter) | Turns eval and guardrail failures into human-review tickets |

## Want a person to review your setup?

The $495 Hi Vibes AI agent audit checks how your AI agents are set up, what they can do, who approves their actions, and how they are stopped, and gives you a written report. [Open the $495 AI agent audit](https://buy.stripe.com/bJeeVcdgh4YLcVW5LJ3kt3s). More from Hi Vibes LLC: [hivibesllc.com](https://hivibesllc.com).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).

Published by Hi Vibes LLC · [hivibesllc.com](https://hivibesllc.com)
