# Detached Post-Quantum Signature Sidecar, v1.1

**Status:** Published Draft v1.1 — December 26, 2026 (additive, backward-compatible with v1.0 receipts; detached signature sidecar only).
**Applies to:** `sha256-compliance-receipts` (receipt format v1) and `human-override-log-spec` (override log format v1).
**Doctrine reference:** `entity-cybersecurity-and-post-quantum-doctrine-2026-12-26.md`, section 1.2 and action plan item 7.
**Schema:** `schemas/receipt-signature-sidecar-v1.1.schema.json`

> SHA-256 hash-chained tamper-evident receipts with optional detached post-quantum signature sidecar; not a SEC Rule 17a-4 compliant recordkeeping archive, not a certification.

A documented human-review record, not legal advice or a certification.

---

## 1. Why a sidecar

The v1 receipt, chain, and override log schemas set `additionalProperties: false`, and the v1 spec says no other top-level fields are allowed. The v1 verifiers reject unknown fields. So a signature cannot be added inside a v1 file without breaking every existing receipt.

The v1.1 sidecar is a separate file. Every v1 file stays byte-for-byte valid, and every v1 verifier keeps working unchanged and ignores the sidecar.

A hash chain shows whether a file changed after it was recorded. It does not show who recorded it. The sidecar adds that proof: a signature over the digest of the v1 file.

## 2. File name

The sidecar sits next to the file it signs and adds `.sig.json`:

| Target file | Sidecar file |
|---|---|
| `receipt-0007.json` | `receipt-0007.sig.json` |
| `chain.json` | `chain.sig.json` |
| `override-log.json` | `override-log.sig.json` |

More than one signer, or a key rotation, uses one sidecar per signature, named `<target>.<public_key_id>.sig.json`.

## 3. Sidecar fields

| Field | Required | Rule |
|---|---|---|
| `schema_version` | Yes | `"1.1-sidecar"` |
| `target_kind` | Yes | `"receipt"`, `"receipt-chain"`, or `"override-log"` |
| `target_schema_version` | No | `"1.0"` |
| `tenant_id` | No | Tenant of the target, when the target has one |
| `target_receipt_sha256` | Yes | 64 lowercase hex characters: SHA-256 of the canonical JSON bytes of the target v1 file |
| `target_receipt_sha384` | No | 96 lowercase hex characters: SHA-384 of the same canonical JSON bytes, for long-horizon hash agility and CNSA 2.0 buyers |
| `target_head_hash` | No | Copy of the target `head_hash`, for chains and logs |
| `target_record_count` | No | Copy of the target `receipt_count` or `record_count` |
| `signature_algorithm` | Yes | One of `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-256s`, `Ed25519+ML-DSA-65` |
| `public_key_id` | Yes | Stable key identifier |
| `public_key_pem_or_b64` | Yes | Public key in PEM or standard base64 |
| `signature_b64` | Yes | Standard base64 signature |
| `signed_at_utc` | Yes | `YYYY-MM-DDTHH:MM:SSZ` |
| `scope_notice` | Yes | Exactly: `SHA-256 hash-chained tamper-evident receipts with optional detached post-quantum signature sidecar; not a SEC Rule 17a-4 compliant recordkeeping archive, not a certification.` |

No other fields are allowed (`additionalProperties: false` on the sidecar itself).

The field names follow the staged v1.1 contract. The doctrine draft in section 1.2 sketched different names (`sidecar_version`, `head_hash`, a `signatures` array). This spec uses the file-digest fields above and keeps one signature per sidecar file, so several signatures are several files.

## 4. What is hashed and what is signed

**Canonical JSON** is the v1 rule set: UTF-8, keys sorted by Unicode code point, compact separators, non-ASCII kept as UTF-8, integers only.

**Target digest.** `target_receipt_sha256` is SHA-256 over the canonical JSON bytes of the whole target v1 file: the receipt object (including its `receipt_hash`), the chain object, or the override log object. For a chain or log, the head hash already commits to every earlier link, so the digest of the whole file covers the whole chain.

**Signed statement.** The signature is computed over the canonical JSON bytes of this object:

```json
{
  "schema_version": "1.1-sidecar",
  "target_kind": "receipt-chain",
  "target_receipt_sha256": "<64 hex>",
  "target_receipt_sha384": "<96 hex, only if present in the sidecar>",
  "signature_algorithm": "ML-DSA-65",
  "public_key_id": "<key id>",
  "signed_at_utc": "2026-12-26T18:00:00Z"
}
```

Binding the algorithm, key ID, and time into the signed bytes stops a signature from being replayed under a different algorithm label or key ID. `target_receipt_sha384` is included only when the sidecar carries it.

**Pure mode.** ML-DSA and SLH-DSA are used in their pure (non-prehash) modes with an empty context string, as the defaults in FIPS 204 and FIPS 205.

**Hybrid.** For `Ed25519+ML-DSA-65`, both algorithms sign the same signed statement. `signature_b64` is the base64 of the canonical JSON `{"ed25519": "<b64>", "ml_dsa_65": "<b64>"}`, and `public_key_pem_or_b64` is the base64 of `{"ed25519": "<b64>", "ml_dsa_65": "<b64>"}`. Both signatures must verify.

## 5. Algorithms

| `signature_algorithm` | Standard | Notes |
|---|---|---|
| `ML-DSA-65` | NIST FIPS 204 | Default lattice-based signature |
| `ML-DSA-87` | NIST FIPS 204 | Highest ML-DSA parameter set; matches the CNSA 2.0 signature choice |
| `SLH-DSA-SHA2-128s` | NIST FIPS 205 | Hash-based alternative that does not rely on lattice assumptions; smaller signatures |
| `SLH-DSA-SHA2-256s` | NIST FIPS 205 | Hash-based, higher security category |
| `Ed25519+ML-DSA-65` | RFC 8032 + NIST FIPS 204 | Hybrid: stays sound if either the classical or the post-quantum part holds |

SHA-256 stays the chain hash. A hash chain does not use public-key cryptography, so Shor's algorithm does not break it. The optional SHA-384 digest is offered alongside SHA-256, not instead of it.

## 6. Verification order

1. Verify the v1 target with the existing v1 verifier. If it fails, stop: the sidecar cannot repair a broken chain.
2. Recompute the canonical JSON of the target and check `target_receipt_sha256`. If `target_receipt_sha384` is present, check it too.
3. If `target_head_hash` or `target_record_count` is present, check it against the target.
4. If `tenant_id` is present and the target has a tenant, check they match.
5. Rebuild the signed statement and verify `signature_b64` with the key named by `public_key_id`.
6. Check `scope_notice`.

**Key trust.** A public key carried inside the sidecar proves nothing by itself, because anyone can attach their own key. The verifier must match `public_key_id` against a key the relying party already trusts, such as a key published by the signer or delivered with the engagement.

A v1 verifier never reads the sidecar. A missing sidecar is not an error for v1.

## 7. Key handling

- Signing private keys are generated and kept offline or in the Vault. They never go in a repo, receipt, sidecar, public page, or chat.
- Publish public keys with their `public_key_id`.
- Key rotation: sign with the new key, and during the overlap also sign with the old key in a second sidecar file.

## 8. Runtime and dependencies

The v1 tools promise zero dependencies and Python standard library only. Standard library Python and Web Crypto do not ship ML-DSA or SLH-DSA today. Any signer or verifier for the sidecar is an optional add-on in a separate module, and the core v1 tools stay dependency-free. Record the library choice and its license before building it. No signer or verifier is included in this staged spec.

## 9. human-override-log-spec

The same sidecar applies with `target_kind` set to `"override-log"`, keyed on the digest of the canonical override log. The privacy floor stays: no reviewer surveillance fields (no keystroke, screen, mouse, webcam, audio, location, or biometric data) in the log or the sidecar.

## 10. Compatibility

- v1 receipts, chains, and override logs are not modified.
- v1 schemas are not modified.
- v1 verifiers are not modified.
- The sidecar is optional. A file without a sidecar is exactly as valid as before.

## 11. Scope

SHA-256 hash-chained tamper-evident receipts with optional detached post-quantum signature sidecar; not a SEC Rule 17a-4 compliant recordkeeping archive, not a certification.

A signature shows who signed a digest of a file. It does not turn the file into a regulatory archive, and it is not legal advice.
