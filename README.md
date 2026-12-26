# sha256-compliance-receipts

Zero-dependency kit for SHA-256 hash-chained tamper-evident receipts, with a verifier that recomputes every hash and link.

These are SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.

A documented human-review record, not legal advice or a certification. Hi Vibes LLC is not a law firm, customs broker, lender, or insurer.

## 30-second quickstart

Python 3.10 or later, standard library only:

```bash
python3 cli/receipts.py create --tenant example-tenant --payload '{"decision":"reviewed","note":"example"}' --recorded-at 2026-12-26T17:00:00Z --out chain.json
python3 cli/receipts.py append --chain chain.json --payload '{"decision":"affirm"}' --recorded-at 2026-12-26T17:05:00Z
python3 cli/receipts.py verify chain.json
```

Verified output:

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

The same commands work with Node.js 18 or later:

```bash
node cli/receipts.mjs verify chain.json
python3 cli/receipts.py verify-vectors
```

`verify` exits `0` on pass and `1` on fail. `verify-vectors` checks the golden chain and the four tamper cases in `vectors/`.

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

## Vectors

| File | Expected result |
|---|---|
| `vectors/valid-chain.json` | PASS |
| `vectors/tampered-field.json` | FAIL, edited payload field |
| `vectors/deleted-receipt.json` | FAIL, missing middle receipt |
| `vectors/reordered.json` | FAIL, swapped receipt order |
| `vectors/wrong-tenant.json` | FAIL, cross-tenant chain splice |

## Limits

A hash chain makes later edits, deletions, insertions, and reordering detectable against the recorded hashes and links. Removing the newest receipts, or rewriting a whole chain and recomputing every hash, is detectable only against a head hash or receipt count kept elsewhere. Pass `--expect-head` and `--expect-count` for that check.

The pre-check tools record the fields entered. They do not examine original documents, screen live government lists, or decide a dispute.

## Related

- [humanintheloop.bot](https://humanintheloop.bot)
- [aicompliancereview.si](https://aicompliancereview.si)
- [hivibesllc.com/trust](https://hivibesllc.com/trust)
- [diamondhandinternational.com](https://diamondhandinternational.com) — Hi Vibes LLC is the contracting party and payee.

Published by Hi Vibes LLC.

## License

MIT. See [LICENSE](LICENSE).
