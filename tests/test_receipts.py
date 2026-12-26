"""Tests for SHA-256 hash-chained tamper-evident receipts."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "cli"))
import receipts  # noqa: E402

PY = ROOT / "cli" / "receipts.py"
NODE = ROOT / "cli" / "receipts.mjs"
VECTORS = ROOT / "vectors"

EXPECT = {
    "valid-chain.json": True,
    "tampered-field.json": False,
    "deleted-receipt.json": False,
    "reordered.json": False,
    "wrong-tenant.json": False,
}


def run(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd or ROOT, text=True, capture_output=True)


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


class SchemaCheck:
    """Small JSON Schema 2020-12 subset used by the published schemas."""

    def __init__(self, schema, root):
        self.schema = schema
        self.root = root

    def resolve(self, schema):
        if "$ref" in schema:
            ref = schema["$ref"]
            if ref.startswith("#/"):
                node = self.root
                for part in ref[2:].split("/"):
                    node = node[part]
                return node
            path = (ROOT / "schemas" / ref).resolve()
            loaded = json.loads(path.read_text(encoding="utf-8"))
            return loaded
        return schema

    def errors(self, instance, schema=None, path="$"):
        schema = self.resolve(schema if schema is not None else self.schema)
        if "$ref" in schema:
            schema = self.resolve(schema)
        found = []
        if "const" in schema and instance != schema["const"]:
            found.append(f"{path}: expected const {schema['const']!r}")
        if "type" in schema:
            expected = schema["type"]
            ok = {
                "object": isinstance(instance, dict),
                "array": isinstance(instance, list),
                "string": isinstance(instance, str),
                "integer": isinstance(instance, int) and not isinstance(instance, bool),
                "boolean": isinstance(instance, bool),
            }.get(expected, True)
            if not ok:
                found.append(f"{path}: expected type {expected}")
                return found
        if isinstance(instance, dict):
            for key in schema.get("required", []):
                if key not in instance:
                    found.append(f"{path}: missing {key}")
            props = schema.get("properties", {})
            if schema.get("additionalProperties") is False:
                for key in instance:
                    if key not in props:
                        found.append(f"{path}: unexpected {key}")
            for key, sub in props.items():
                if key in instance:
                    found.extend(self.errors(instance[key], sub, f"{path}.{key}"))
        if isinstance(instance, list) and "items" in schema:
            for i, item in enumerate(instance):
                found.extend(self.errors(item, schema["items"], f"{path}[{i}]"))
        if isinstance(instance, str):
            if "minLength" in schema and len(instance) < schema["minLength"]:
                found.append(f"{path}: shorter than minLength")
            if "maxLength" in schema and len(instance) > schema["maxLength"]:
                found.append(f"{path}: longer than maxLength")
            if "pattern" in schema:
                import re
                if re.search(schema["pattern"], instance) is None:
                    found.append(f"{path}: does not match pattern")
        if isinstance(instance, int) and not isinstance(instance, bool) and "minimum" in schema:
            if instance < schema["minimum"]:
                found.append(f"{path}: below minimum")
        return found


class ReceiptCliTests(unittest.TestCase):
    def test_create_append_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            chain = Path(tmp) / "chain.json"
            created = run([
                sys.executable, str(PY), "create",
                "--tenant", "example-tenant",
                "--payload", '{"decision":"reviewed","note":"example"}',
                "--recorded-at", "2026-12-26T17:00:00Z",
                "--out", str(chain),
            ])
            self.assertEqual(created.returncode, 0, created.stderr)
            appended = run([
                sys.executable, str(PY), "append",
                "--chain", str(chain),
                "--payload", '{"decision":"affirm"}',
                "--recorded-at", "2026-12-26T17:05:00Z",
            ])
            self.assertEqual(appended.returncode, 0, appended.stderr)
            verified = run([sys.executable, str(PY), "verify", str(chain)])
            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
            self.assertIn("PASS", verified.stdout)
            doc = load(chain)
            self.assertEqual(doc["receipt_count"], 2)
            self.assertEqual(doc["receipts"][0]["prev_hash"], "0" * 64)
            self.assertEqual(doc["receipts"][1]["prev_hash"], doc["receipts"][0]["receipt_hash"])
            self.assertEqual(
                doc["receipts"][0]["receipt_hash"],
                "1cc19e16f6e3a27b8eaf03586ad537c60306721602e2db82ec81946bcec69e4d",
            )

    def test_verify_fails_after_edit(self):
        with tempfile.TemporaryDirectory() as tmp:
            chain = Path(tmp) / "chain.json"
            run([
                sys.executable, str(PY), "create",
                "--tenant", "example-tenant",
                "--payload", '{"decision":"reviewed"}',
                "--recorded-at", "2026-12-26T17:00:00Z",
                "--out", str(chain),
            ])
            doc = load(chain)
            doc["receipts"][0]["payload"]["decision"] = "changed"
            chain.write_text(json.dumps(doc), encoding="utf-8")
            verified = run([sys.executable, str(PY), "verify", str(chain)])
            self.assertEqual(verified.returncode, 1)
            self.assertIn("FAIL", verified.stdout)

    def test_append_refuses_broken_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "broken.json"
            broken.write_text((VECTORS / "tampered-field.json").read_text(encoding="utf-8"), encoding="utf-8")
            result = run([
                sys.executable, str(PY), "append",
                "--chain", str(broken),
                "--payload", '{"decision":"affirm"}',
                "--recorded-at", "2026-12-26T18:00:00Z",
            ])
            self.assertEqual(result.returncode, 1)

    def test_vectors(self):
        result = run([sys.executable, str(PY), "verify-vectors"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("5/5", result.stdout)
        for name, expect_pass in EXPECT.items():
            report = receipts.verify_document(load(VECTORS / name))
            self.assertEqual(report["ok"], expect_pass, name + ": " + "; ".join(report["errors"]))

    def test_wrong_tenant_is_tenant_diagnostic(self):
        report = receipts.verify_document(load(VECTORS / "wrong-tenant.json"))
        self.assertFalse(report["ok"])
        self.assertTrue(any("cross-tenant splice" in err for err in report["errors"]))

    def test_cross_cli_byte_for_byte_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            py_chain = Path(tmp) / "py.json"
            node_chain = Path(tmp) / "node.json"
            payload = '{"decision":"reviewed","note":"café 😀","count":2}'
            py_create = run([
                sys.executable, str(PY), "create", "--tenant", "parity-tenant",
                "--payload", payload, "--recorded-at", "2026-12-26T17:00:00Z", "--out", str(py_chain),
            ])
            node_create = run([
                "node", str(NODE), "create", "--tenant", "parity-tenant",
                "--payload", payload, "--recorded-at", "2026-12-26T17:00:00Z", "--out", str(node_chain),
            ])
            self.assertEqual(py_create.returncode, 0, py_create.stderr)
            self.assertEqual(node_create.returncode, 0, node_create.stderr)
            for extra, when in (('{"step":2}', "2026-12-26T17:05:00Z"), ('{"step":3}', "2026-12-26T17:10:00Z")):
                self.assertEqual(run([
                    sys.executable, str(PY), "append", "--chain", str(py_chain),
                    "--payload", extra, "--recorded-at", when,
                ]).returncode, 0)
                self.assertEqual(run([
                    "node", str(NODE), "append", "--chain", str(node_chain),
                    "--payload", extra, "--recorded-at", when,
                ]).returncode, 0)
            self.assertEqual(py_chain.read_bytes(), node_chain.read_bytes())
            py_doc = load(py_chain)
            node_doc = load(node_chain)
            self.assertEqual(
                [r["receipt_hash"] for r in py_doc["receipts"]],
                [r["receipt_hash"] for r in node_doc["receipts"]],
            )

    def test_vector_hashes_match_node(self):
        for name in EXPECT:
            py = run([sys.executable, str(PY), "verify", str(VECTORS / name), "--json"])
            node = run(["node", str(NODE), "verify", str(VECTORS / name), "--json"])
            self.assertEqual(py.returncode, node.returncode, name)
            py_report = json.loads(py.stdout)
            node_report = json.loads(node.stdout)
            self.assertEqual(py_report["ok"], node_report["ok"], name)
            self.assertEqual(
                [row["recomputed_hash"] for row in py_report["rows"]],
                [row["recomputed_hash"] for row in node_report["rows"]],
                name,
            )
            self.assertEqual(py_report["errors"], node_report["errors"], name)

    def test_schema_documents_are_2020_12(self):
        for name in ("receipt.schema.json", "chain.schema.json"):
            schema = load(ROOT / "schemas" / name)
            self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertEqual(schema["type"], "object")

    def test_valid_chain_matches_schemas(self):
        receipt_schema = load(ROOT / "schemas" / "receipt.schema.json")
        chain_schema = load(ROOT / "schemas" / "chain.schema.json")
        chain = load(VECTORS / "valid-chain.json")
        chain_errors = SchemaCheck(chain_schema, chain_schema).errors(chain)
        self.assertEqual(chain_errors, [])
        checker = SchemaCheck(receipt_schema, receipt_schema)
        for receipt in chain["receipts"]:
            self.assertEqual(checker.errors(receipt), [])

    def test_canonical_key_order_and_unicode(self):
        text = receipts.canonical_json({"b": 1, "a": "café", "Z": True})
        self.assertEqual(text, '{"Z":true,"a":"café","b":1}')


if __name__ == "__main__":
    unittest.main()
