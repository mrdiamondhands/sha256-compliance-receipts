import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const kit = require(join(root, "browser", "receipt-kit.js"));
const nodeCli = join(root, "cli", "receipts.mjs");
const pyCli = join(root, "cli", "receipts.py");

const vectors = {
  "valid-chain.json": true,
  "tampered-field.json": false,
  "deleted-receipt.json": false,
  "reordered.json": false,
  "wrong-tenant.json": false,
};

function load(name) {
  return JSON.parse(readFileSync(join(root, "vectors", name), "utf8"));
}

function run(cmd, args) {
  return spawnSync(cmd, args, { encoding: "utf8" });
}

test("node cli create, append, and verify", () => {
  const dir = mkdtempSync(join(tmpdir(), "receipts-"));
  const chain = join(dir, "chain.json");
  const created = run("node", [
    nodeCli, "create", "--tenant", "example-tenant",
    "--payload", '{"decision":"reviewed","note":"example"}',
    "--recorded-at", "2026-12-26T17:00:00Z", "--out", chain,
  ]);
  assert.equal(created.status, 0, created.stderr);
  const appended = run("node", [
    nodeCli, "append", "--chain", chain,
    "--payload", '{"decision":"affirm"}',
    "--recorded-at", "2026-12-26T17:05:00Z",
  ]);
  assert.equal(appended.status, 0, appended.stderr);
  const verified = run("node", [nodeCli, "verify", chain]);
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);
  assert.match(verified.stdout, /PASS/);
  const doc = JSON.parse(readFileSync(chain, "utf8"));
  assert.equal(doc.receipts[0].receipt_hash, "1cc19e16f6e3a27b8eaf03586ad537c60306721602e2db82ec81946bcec69e4d");
});

test("node verify-vectors meets all five expectations", () => {
  const result = run("node", [nodeCli, "verify-vectors"]);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /5\/5/);
});

test("browser kit canonical JSON matches the documented form", () => {
  assert.equal(kit.canonicalJson({ b: 1, a: "café", Z: true }), '{"Z":true,"a":"café","b":1}');
});

test("browser kit verifies all five vectors as expected", async () => {
  for (const [name, expectPass] of Object.entries(vectors)) {
    const report = await kit.verifyDocument(load(name));
    assert.equal(report.ok, expectPass, name + ": " + report.errors.join("; "));
  }
});

test("browser kit hashes match Python and Node on all five vectors", async () => {
  for (const name of Object.keys(vectors)) {
    const py = run("python3", [pyCli, "verify", join(root, "vectors", name), "--json"]);
    const node = run("node", [nodeCli, "verify", join(root, "vectors", name), "--json"]);
    const pyReport = JSON.parse(py.stdout);
    const nodeReport = JSON.parse(node.stdout);
    const browser = await kit.verifyDocument(load(name));
    assert.deepEqual(
      browser.rows.map((row) => row.recomputed_hash),
      pyReport.rows.map((row) => row.recomputed_hash),
      name,
    );
    assert.deepEqual(
      browser.rows.map((row) => row.recomputed_hash),
      nodeReport.rows.map((row) => row.recomputed_hash),
      name,
    );
    assert.equal(browser.ok, pyReport.ok, name);
  }
});

test("browser kit create matches the Python genesis receipt", async () => {
  const chain = await kit.createChain({
    tenantId: "example-tenant",
    recordedAt: "2026-12-26T17:00:00Z",
    eventType: "human_review",
    payload: { decision: "reviewed", note: "example" },
  });
  assert.equal(chain.receipts[0].receipt_hash, "1cc19e16f6e3a27b8eaf03586ad537c60306721602e2db82ec81946bcec69e4d");
  assert.equal(chain.receipts[0].prev_hash, "0".repeat(64));
  const report = await kit.verifyDocument(chain);
  assert.equal(report.ok, true, report.errors.join("; "));
});
