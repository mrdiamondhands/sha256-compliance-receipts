# Receipt format v1

This document defines the canonical JSON format for SHA-256 hash-chained tamper-evident receipts, schema version `1.0`.

These are SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.

A documented human-review record, not legal advice or a certification. Hi Vibes LLC is not a law firm, customs broker, lender, or insurer.

## Canonical JSON

Hashes are computed over canonical JSON with these rules:

1. Encode the canonical text as UTF-8.
2. Sort object keys by Unicode code point, not by UTF-16 code unit.
3. Use compact separators: `,` between items and `:` between a key and its value. No extra whitespace.
4. Keep non-ASCII characters as UTF-8. Do not escape them as `\uXXXX`.
5. Escape only the characters JSON requires: quotation mark, reverse solidus, and control characters U+0000 through U+001F.
6. Numbers must be integers in the inclusive range `-9007199254740991` to `9007199254740991`. Non-integer numbers are rejected so Python, Node.js, and browsers serialize the same bytes. An integral value written as `2.0` is treated as the integer `2`.
7. `true`, `false`, and `null` use their JSON spellings.

Python reference: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` after integral floats are normalized to integers.

## Receipt object

| Field | Rule |
|---|---|
| `schema_version` | `"1.0"` |
| `receipt_id` | Stable identifier. If the caller does not supply one, it is `rcpt_` plus the first 24 hex characters of SHA-256 over the canonical JSON of `{payload_sha256, recorded_at, sequence, tenant_id}`. |
| `tenant_id` | Tenant that owns this chain. Letters, digits, dot, underscore, and hyphen. 1 to 64 characters. |
| `sequence` | Integer starting at `0`, increasing by 1 for each later receipt in the same tenant chain. |
| `prev_hash` | For sequence `0`, the genesis value `"0"` repeated 64 times. Otherwise the `receipt_hash` of the previous receipt in the same tenant chain. |
| `recorded_at` | UTC timestamp `YYYY-MM-DDTHH:MM:SSZ`. |
| `event_type` | Short event label, for example `human_review` or `precheck`. |
| `payload` | JSON object recorded by the receipt. |
| `payload_sha256` | SHA-256 hex digest of the canonical JSON of `payload`. |
| `hash_algorithm` | `"sha256"` |
| `recordkeeping_note` | `SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.` |
| `scope` | `A documented human-review record, not legal advice or a certification.` |
| `receipt_hash` | SHA-256 hex digest of the canonical JSON of the receipt with `receipt_hash` omitted. |

No other top-level fields are allowed.

## Chain object

| Field | Rule |
|---|---|
| `schema_version` | `"1.0"` |
| `tenant_id` | Tenant for every receipt in `receipts`. |
| `receipt_count` | Number of receipts. |
| `head_hash` | `receipt_hash` of the last receipt, or the genesis value if the chain is empty. |
| `receipts` | Array of receipt objects, in sequence order. |

## Per-tenant chain isolation

Each tenant has its own chain. The first receipt of a tenant uses the genesis `prev_hash`. A receipt from another tenant must not be spliced into the chain, even if that receipt's own hash recomputes and its `prev_hash` points at the preceding receipt. Verification fails when any receipt `tenant_id` differs from the chain `tenant_id`.

## Verification algorithm

1. Read a chain object, one receipt object, or an array of receipts.
2. If the input is a chain object, check `schema_version`, reject unknown chain fields, check that `receipt_count` equals the number of receipts, and check that `head_hash` equals the last `receipt_hash`.
3. For each receipt at index `i`:
   - Require every v1 field and reject unknown fields.
   - Require `schema_version` `"1.0"` and `hash_algorithm` `"sha256"`.
   - Require the v1 `recordkeeping_note` and `scope`.
   - Require `tenant_id` to equal the chain tenant.
   - Require `sequence` to equal `i`.
   - If `i` is `0`, require `prev_hash` to be the genesis value. Otherwise require `prev_hash` to equal the previous receipt's stored `receipt_hash`.
   - Recompute `payload_sha256` from `payload`.
   - Recompute `receipt_hash` from the receipt with `receipt_hash` omitted.
   - Require `recorded_at` to be a real UTC timestamp in the v1 format.
4. A single receipt that is not sequence `0` cannot prove its link by itself. Verification of that lone receipt fails until the full chain is supplied.
5. The result is `PASS` only when no check fails. Otherwise the result is `FAIL`, with diagnostics for edited fields, missing receipts, reordered receipts, and cross-tenant splices.

Exit code `0` means pass. Exit code `1` means verification failed. Exit code `2` means the input could not be read.

## Limits

A hash chain shows later edits, deletions, insertions, and reordering when the checked file is compared with its recorded hashes and links. Removing the newest receipts, or rewriting an entire chain and recomputing every hash, can be detected only against a head hash or receipt count kept somewhere else. Use `--expect-head` and `--expect-count` for that comparison.

The format records what a person or a local pre-check entered. It does not decide a legal, customs, banking, or licensing question.
