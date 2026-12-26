#!/usr/bin/env python3
"""SHA-256 hash-chained tamper-evident receipts.

Python 3.10+ standard library only. Zero network calls.

Receipt wording: SHA-256 hash-chained tamper-evident receipts.
These receipts are not a SEC Rule 17a-4 compliant recordkeeping archive.
A documented human-review record, not legal advice or a certification.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
GENESIS_PREV_HASH = "0" * 64
HASH_ALGORITHM = "sha256"
RECORDKEEPING_NOTE = (
    "SHA-256 hash-chained tamper-evident receipts, "
    "not a SEC Rule 17a-4 compliant recordkeeping archive."
)
SCOPE = "A documented human-review record, not legal advice or a certification."
MAX_SAFE_INT = 9007199254740991

RECEIPT_FIELDS = (
    "schema_version",
    "receipt_id",
    "tenant_id",
    "sequence",
    "prev_hash",
    "recorded_at",
    "event_type",
    "payload",
    "payload_sha256",
    "hash_algorithm",
    "recordkeeping_note",
    "scope",
    "receipt_hash",
)
CHAIN_FIELDS = (
    "schema_version",
    "tenant_id",
    "receipt_count",
    "head_hash",
    "receipts",
)

VECTOR_EXPECTATIONS = {
    "valid-chain.json": True,
    "tampered-field.json": False,
    "deleted-receipt.json": False,
    "reordered.json": False,
    "wrong-tenant.json": False,
}


class ReceiptError(ValueError):
    """Input or format error."""


def canonical_json(obj: Any) -> str:
    """UTF-8 JSON with keys sorted by Unicode code point and compact separators."""
    _assert_json_value(obj, "$")
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _assert_json_value(value: Any, path: str) -> None:
    if value is None or isinstance(value, str) or isinstance(value, bool):
        return
    if isinstance(value, int) and not isinstance(value, bool):
        if abs(value) > MAX_SAFE_INT:
            raise ReceiptError(f"{path}: integer is outside the safe range for cross-language hashing")
        return
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ReceiptError(f"{path}: non-finite numbers are not allowed")
        if value == 0.0:
            return
        if value.is_integer() and abs(value) <= MAX_SAFE_INT:
            return
        raise ReceiptError(
            f"{path}: non-integer numbers are not allowed in canonical receipt JSON"
        )
    if isinstance(value, list):
        for i, item in enumerate(value):
            _assert_json_value(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ReceiptError(f"{path}: object keys must be strings")
            _assert_json_value(item, f"{path}.{key}")
        return
    raise ReceiptError(f"{path}: unsupported JSON value type {type(value).__name__}")


def normalize_numbers(value: Any) -> Any:
    """Turn integral floats into ints so Python and JavaScript serialize them the same way."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value == 0.0:
            return 0
        if value.is_integer():
            return int(value)
        return value
    if isinstance(value, list):
        return [normalize_numbers(item) for item in value]
    if isinstance(value, dict):
        return {key: normalize_numbers(item) for key, item in value.items()}
    return value


def payload_digest(payload: Any) -> str:
    return sha256_hex(canonical_json(normalize_numbers(payload)))


def receipt_digest(receipt: dict[str, Any]) -> str:
    body = {k: v for k, v in receipt.items() if k != "receipt_hash"}
    return sha256_hex(canonical_json(normalize_numbers(body)))


def derive_receipt_id(tenant_id: str, sequence: int, recorded_at: str, payload_sha256: str) -> str:
    material = canonical_json(
        {
            "payload_sha256": payload_sha256,
            "recorded_at": recorded_at,
            "sequence": sequence,
            "tenant_id": tenant_id,
        }
    )
    return "rcpt_" + sha256_hex(material)[:24]


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def check_recorded_at(value: str) -> None:
    if not isinstance(value, str):
        raise ReceiptError("recorded_at must be a UTC timestamp string")
    try:
        parsed = dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ReceiptError("recorded_at must match YYYY-MM-DDTHH:MM:SSZ") from exc
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise ReceiptError("recorded_at must match YYYY-MM-DDTHH:MM:SSZ")


def check_tenant(tenant_id: str) -> None:
    if not isinstance(tenant_id, str) or not tenant_id:
        raise ReceiptError("tenant_id is required")
    if len(tenant_id) > 64:
        raise ReceiptError("tenant_id must be 64 characters or fewer")
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
    if tenant_id[0] not in allowed or any(ch not in allowed for ch in tenant_id):
        raise ReceiptError("tenant_id may use letters, digits, dot, underscore, and hyphen")


def build_receipt(
    *,
    tenant_id: str,
    sequence: int,
    prev_hash: str,
    recorded_at: str,
    event_type: str,
    payload: Any,
    receipt_id: str | None = None,
) -> dict[str, Any]:
    check_tenant(tenant_id)
    check_recorded_at(recorded_at)
    if not isinstance(event_type, str) or not event_type:
        raise ReceiptError("event_type is required")
    if not isinstance(payload, dict):
        raise ReceiptError("payload must be a JSON object")
    payload = normalize_numbers(payload)
    digest = payload_digest(payload)
    receipt = {
        "schema_version": SCHEMA_VERSION,
        "receipt_id": receipt_id or derive_receipt_id(tenant_id, sequence, recorded_at, digest),
        "tenant_id": tenant_id,
        "sequence": sequence,
        "prev_hash": prev_hash,
        "recorded_at": recorded_at,
        "event_type": event_type,
        "payload": payload,
        "payload_sha256": digest,
        "hash_algorithm": HASH_ALGORITHM,
        "recordkeeping_note": RECORDKEEPING_NOTE,
        "scope": SCOPE,
    }
    receipt["receipt_hash"] = receipt_digest(receipt)
    return receipt


def build_chain(tenant_id: str, receipts: list[dict[str, Any]]) -> dict[str, Any]:
    head = receipts[-1]["receipt_hash"] if receipts else GENESIS_PREV_HASH
    return {
        "schema_version": SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "receipt_count": len(receipts),
        "head_hash": head,
        "receipts": receipts,
    }


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def verify_receipt_object(receipt: Any, index: int, expected_tenant: str | None, expected_prev: str | None) -> list[str]:
    errors: list[str] = []
    label = f"receipt {index}"
    if not isinstance(receipt, dict):
        return [f"{label}: not a JSON object"]
    missing = [field for field in RECEIPT_FIELDS if field not in receipt]
    if missing:
        errors.append(f"{label}: missing fields: {', '.join(missing)}")
        return errors
    extra = [field for field in receipt.keys() if field not in RECEIPT_FIELDS]
    if extra:
        errors.append(f"{label}: unexpected fields: {', '.join(sorted(extra))}")
    if receipt.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"{label}: schema_version must be \"{SCHEMA_VERSION}\"")
    if receipt.get("hash_algorithm") != HASH_ALGORITHM:
        errors.append(f"{label}: hash_algorithm must be sha256")
    if receipt.get("recordkeeping_note") != RECORDKEEPING_NOTE:
        errors.append(f"{label}: recordkeeping_note does not match the v1 note")
    if receipt.get("scope") != SCOPE:
        errors.append(f"{label}: scope does not match the v1 scope line")
    tenant = receipt.get("tenant_id")
    if expected_tenant is not None and tenant != expected_tenant:
        errors.append(
            f"{label}: tenant_id {json.dumps(tenant, ensure_ascii=False)} does not match chain tenant {json.dumps(expected_tenant, ensure_ascii=False)} (cross-tenant splice)"
        )
    sequence = receipt.get("sequence")
    if sequence != index:
        errors.append(f"{label}: sequence is {sequence!r}, expected {index}")
    prev = receipt.get("prev_hash")
    if not _is_hex64(prev):
        errors.append(f"{label}: prev_hash is not a lowercase SHA-256 hex digest")
    elif expected_prev is not None and prev != expected_prev:
        if index == 0:
            errors.append(f"{label}: prev_hash is not the genesis value")
        else:
            errors.append(f"{label}: prev_hash does not match the previous receipt_hash (broken link)")
    if not isinstance(receipt.get("payload"), dict):
        errors.append(f"{label}: payload must be a JSON object")
    else:
        try:
            expected_payload = payload_digest(receipt["payload"])
        except ReceiptError as exc:
            errors.append(f"{label}: payload cannot be canonicalized: {exc}")
            expected_payload = None
        if expected_payload is not None and receipt.get("payload_sha256") != expected_payload:
            errors.append(f"{label}: payload_sha256 does not match the payload (edited field)")
    try:
        expected_hash = receipt_digest(receipt)
    except ReceiptError as exc:
        errors.append(f"{label}: receipt cannot be canonicalized: {exc}")
        expected_hash = None
    stored = receipt.get("receipt_hash")
    if not _is_hex64(stored):
        errors.append(f"{label}: receipt_hash is not a lowercase SHA-256 hex digest")
    elif expected_hash is not None and stored != expected_hash:
        errors.append(f"{label}: receipt_hash does not match the recomputed SHA-256 (edited field)")
    recorded = receipt.get("recorded_at")
    try:
        check_recorded_at(recorded)
    except ReceiptError as exc:
        errors.append(f"{label}: {exc}")
    return errors


def load_document(path: str) -> Any:
    raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ReceiptError(f"could not read JSON: {exc}") from exc


def extract_chain(document: Any) -> tuple[dict[str, Any] | None, list[Any], str | None]:
    """Return (chain_or_none, receipts, tenant_hint)."""
    if isinstance(document, list):
        tenant = document[0].get("tenant_id") if document and isinstance(document[0], dict) else None
        return None, document, tenant if isinstance(tenant, str) else None
    if isinstance(document, dict) and isinstance(document.get("receipts"), list):
        tenant = document.get("tenant_id")
        return document, document["receipts"], tenant if isinstance(tenant, str) else None
    if isinstance(document, dict) and "receipt_hash" in document:
        tenant = document.get("tenant_id")
        return None, [document], tenant if isinstance(tenant, str) else None
    raise ReceiptError("expected a chain object, a receipt object, or an array of receipts")


def verify_document(document: Any) -> dict[str, Any]:
    chain, receipts, tenant = extract_chain(document)
    errors: list[str] = []
    rows: list[dict[str, Any]] = []
    if not receipts:
        errors.append("chain contains no receipts")
    if chain is not None:
        extra = [field for field in chain.keys() if field not in CHAIN_FIELDS]
        if extra:
            errors.append("chain: unexpected fields: " + ", ".join(sorted(extra)))
        if chain.get("schema_version") != SCHEMA_VERSION:
            errors.append(f"chain: schema_version must be \"{SCHEMA_VERSION}\"")
        if chain.get("receipt_count") != len(receipts):
            errors.append(
                f"chain: receipt_count is {chain.get('receipt_count')!r}, expected {len(receipts)}"
            )
        if receipts:
            last_hash = receipts[-1].get("receipt_hash") if isinstance(receipts[-1], dict) else None
            if chain.get("head_hash") != last_hash:
                errors.append("chain: head_hash does not match the last receipt_hash")
        elif chain.get("head_hash") != GENESIS_PREV_HASH:
            errors.append("chain: empty chain head_hash must be the genesis value")

    expected_prev = GENESIS_PREV_HASH
    chain_tenant = tenant
    for index, receipt in enumerate(receipts):
        receipt_errors = verify_receipt_object(receipt, index, chain_tenant, expected_prev)
        errors.extend(receipt_errors)
        stored = receipt.get("receipt_hash") if isinstance(receipt, dict) else None
        recomputed = None
        if isinstance(receipt, dict):
            try:
                recomputed = receipt_digest(receipt)
            except ReceiptError:
                recomputed = None
        rows.append(
            {
                "index": index,
                "sequence": receipt.get("sequence") if isinstance(receipt, dict) else None,
                "tenant_id": receipt.get("tenant_id") if isinstance(receipt, dict) else None,
                "receipt_id": receipt.get("receipt_id") if isinstance(receipt, dict) else None,
                "stored_hash": stored,
                "recomputed_hash": recomputed,
                "ok": not receipt_errors,
            }
        )
        expected_prev = stored if isinstance(stored, str) else ""

    # A lone receipt that is not the genesis receipt cannot prove its link.
    if chain is None and len(receipts) == 1 and isinstance(receipts[0], dict):
        if receipts[0].get("sequence") not in (0, None) and not errors:
            errors.append(
                "receipt 0: this receipt is not first in its chain, so its prev_hash link needs the full chain"
            )

    ok = not errors
    head = None
    if receipts and isinstance(receipts[-1], dict):
        head = receipts[-1].get("receipt_hash")
    return {
        "ok": ok,
        "result": "PASS" if ok else "FAIL",
        "receipt_count": len(receipts),
        "tenant_id": chain_tenant,
        "head_hash": head,
        "errors": errors,
        "rows": rows,
        "recordkeeping_note": RECORDKEEPING_NOTE,
        "scope": SCOPE,
    }


def read_payload(payload: str | None, payload_file: str | None) -> Any:
    if payload and payload_file:
        raise ReceiptError("use either --payload or --payload-file, not both")
    if payload_file:
        raw = sys.stdin.read() if payload_file == "-" else Path(payload_file).read_text(encoding="utf-8")
    elif payload:
        if payload.startswith("@"):
            raw = Path(payload[1:]).read_text(encoding="utf-8")
        else:
            raw = payload
    else:
        raise ReceiptError("provide --payload or --payload-file")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ReceiptError(f"payload is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ReceiptError("payload must be a JSON object")
    return value


def write_json(path: str | None, document: Any) -> None:
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    if path:
        Path(path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def cmd_create(args: argparse.Namespace) -> int:
    payload = read_payload(args.payload, args.payload_file)
    recorded_at = args.recorded_at or utc_now()
    receipt = build_receipt(
        tenant_id=args.tenant,
        sequence=0,
        prev_hash=GENESIS_PREV_HASH,
        recorded_at=recorded_at,
        event_type=args.event_type,
        payload=payload,
        receipt_id=args.receipt_id,
    )
    chain = build_chain(args.tenant, [receipt])
    write_json(args.out, chain)
    if args.out:
        print(f"created {args.out}")
        print(f"receipt_hash {receipt['receipt_hash']}")
        print(RECORDKEEPING_NOTE)
    return 0


def cmd_append(args: argparse.Namespace) -> int:
    document = load_document(args.chain)
    report = verify_document(document)
    if not report["ok"]:
        print("FAIL: refusing to append to a chain that does not verify", file=sys.stderr)
        for err in report["errors"]:
            print(err, file=sys.stderr)
        return 1
    chain, receipts, tenant = extract_chain(document)
    if chain is None:
        if len(receipts) != 1:
            chain = build_chain(tenant or "", receipts)  # type: ignore[arg-type]
        else:
            chain = build_chain(str(tenant), list(receipts))
    if not receipts:
        raise ReceiptError("cannot append to an empty chain; use create")
    payload = read_payload(args.payload, args.payload_file)
    recorded_at = args.recorded_at or utc_now()
    prev = receipts[-1]["receipt_hash"]
    receipt = build_receipt(
        tenant_id=str(tenant),
        sequence=len(receipts),
        prev_hash=prev,
        recorded_at=recorded_at,
        event_type=args.event_type,
        payload=payload,
        receipt_id=args.receipt_id,
    )
    updated = build_chain(str(tenant), list(receipts) + [receipt])
    out = args.out or (None if args.chain == "-" else args.chain)
    if args.chain == "-" and not args.out:
        write_json(None, updated)
    else:
        write_json(out, updated)
        print(f"appended {out}")
        print(f"receipt_hash {receipt['receipt_hash']}")
        print(RECORDKEEPING_NOTE)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    document = load_document(args.path)
    report = verify_document(document)
    if args.expect_head and report.get("head_hash") != args.expect_head:
        report["ok"] = False
        report["result"] = "FAIL"
        report["errors"].append("head_hash does not match --expect-head")
    if args.expect_count is not None and report.get("receipt_count") != args.expect_count:
        report["ok"] = False
        report["result"] = "FAIL"
        report["errors"].append("receipt_count does not match --expect-count")
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(report["result"])
        print(f"receipts: {report['receipt_count']}")
        if report.get("tenant_id"):
            print(f"tenant_id: {report['tenant_id']}")
        if report.get("head_hash"):
            print(f"head_hash: {report['head_hash']}")
        for row in report["rows"]:
            status = "ok" if row["ok"] else "FAIL"
            print(
                f"  [{row['index']}] sequence={row['sequence']} tenant={row['tenant_id']} {status}"
            )
        for err in report["errors"]:
            print(f"  - {err}")
        print(RECORDKEEPING_NOTE)
        print(SCOPE)
    return 0 if report["ok"] else 1


def cmd_verify_vectors(args: argparse.Namespace) -> int:
    directory = Path(args.directory)
    failures = 0
    checked = 0
    for name, expect_pass in VECTOR_EXPECTATIONS.items():
        path = directory / name
        checked += 1
        if not path.is_file():
            print(f"FAIL {name}: file missing")
            failures += 1
            continue
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
            report = verify_document(document)
        except (OSError, json.JSONDecodeError, ReceiptError) as exc:
            print(f"FAIL {name}: {exc}")
            failures += 1
            continue
        passed = bool(report["ok"])
        if passed == expect_pass:
            outcome = "PASS" if expect_pass else "FAIL as expected"
            print(f"OK {name}: {outcome}")
        else:
            failures += 1
            wanted = "PASS" if expect_pass else "FAIL"
            got = "PASS" if passed else "FAIL"
            print(f"FAIL {name}: expected {wanted}, got {got}")
            for err in report["errors"]:
                print(f"  - {err}")
    if failures:
        print(f"verify-vectors: {checked - failures}/{checked} expectations met")
        return 1
    print(f"verify-vectors: {checked}/{checked} expectations met")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Create, append, and verify SHA-256 hash-chained tamper-evident receipts."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create", help="start a new per-tenant chain with one receipt")
    create.add_argument("--tenant", required=True)
    create.add_argument("--payload")
    create.add_argument("--payload-file")
    create.add_argument("--event-type", default="human_review")
    create.add_argument("--recorded-at")
    create.add_argument("--receipt-id")
    create.add_argument("--out")
    create.set_defaults(func=cmd_create)

    append = sub.add_parser("append", help="append one receipt to an existing chain")
    append.add_argument("--chain", required=True)
    append.add_argument("--payload")
    append.add_argument("--payload-file")
    append.add_argument("--event-type", default="human_review")
    append.add_argument("--recorded-at")
    append.add_argument("--receipt-id")
    append.add_argument("--out")
    append.set_defaults(func=cmd_append)

    verify = sub.add_parser("verify", help="recompute a receipt or chain and report pass/fail")
    verify.add_argument("path")
    verify.add_argument("--expect-head")
    verify.add_argument("--expect-count", type=int)
    verify.add_argument("--json", action="store_true")
    verify.set_defaults(func=cmd_verify)

    vectors = sub.add_parser("verify-vectors", help="check the golden and tamper vectors")
    vectors.add_argument("directory", nargs="?", default=str(Path(__file__).resolve().parent.parent / "vectors"))
    vectors.set_defaults(func=cmd_verify_vectors)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ReceiptError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
